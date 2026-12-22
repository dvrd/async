package tls

import "core:crypto/x509"
import "core:io"
import "core:log"
import "core:mem"
import "core:net"
import "core:testing"
import "core:time"

idle_test_submit :: proc(
	_: rawptr,
	_: ^net.Async_Operation,
	_: net.Async_Operation_Kind,
	_: []u8,
	_: time.Tick,
) -> net.Network_Error {panic("classification performed IO")}

idle_test_cancel :: proc(_: rawptr, _: ^net.Async_Operation) -> net.Network_Error {
	panic("classification cancelled IO")
}

idle_test_schedule :: proc(_: rawptr, _: proc(rawptr), _: rawptr) {panic("classification scheduled work")}

idle_test_ready :: proc() -> Async_Conn {
	result: Async_Conn
	result.initialized = true
	result.transport = {
		submit = idle_test_submit,
		cancel = idle_test_cancel,
	}
	result.executor = {
		schedule = idle_test_schedule,
	}
	result.protocol.phase = .Established
	result.protocol.handshake_complete = true
	result.protocol.application.initialized = true
	record_protection_init(&result.protocol.application.send, [16]u8{}, [12]u8{})
	record_protection_init(&result.protocol.application.receive, [16]u8{}, [12]u8{})
	return result
}

idle_test_expect :: proc(t: ^testing.T, c: ^Async_Conn, want: Async_Idle_State) {
	before := c^
	previous := context
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	actual := async_idle_state(c)
	context = previous
	testing.expect_value(t, actual, want)
	testing.expect_value(t, mem.compare(mem.byte_slice(c, size_of(c^)), mem.byte_slice(&before, size_of(before))), 0)
}

@(test)
async_idle_local_ready_is_pure_and_ignores_consumed_history :: proc(t: ^testing.T) {
	c := idle_test_ready()
	idle_test_expect(t, &c, .Ready)
	c.finishing = true
	c.flight_used = 37
	c.tx_size = 87
	c.tx_plain_count = 19
	c.read_cancel = true
	c.write_cancel = true
	c.read_deadline = {
		_nsec = 9,
	}
	c.write_deadline = {
		_nsec = 17,
	}
	c.rx.result = {
		count = 5,
		err = net.Connection_Error.Cancelled,
	}
	c.tx.result = {
		count = 7,
	}
	c.shutdown.result = {
		err = net.TCP_Send_Error.Timeout,
	}
	c.protocol.application.inbound_at = 13
	c.protocol.application.inbound_size = 13
	c.rx_wire[0] = 91
	c.rx_plain[0] = 73
	c.tx_wire[0] = 37
	idle_test_expect(t, &c, .Ready)
}

@(test)
async_idle_invalid_local_shapes_and_unauthenticated_state_fail_closed :: proc(t: ^testing.T) {
	testing.expect_value(t, async_idle_state(nil), .Invalid)
	zero: Async_Conn
	idle_test_expect(t, &zero, .Invalid)
	c := idle_test_ready()
	c.transport.submit = nil
	idle_test_expect(t, &c, .Invalid)
	c = idle_test_ready()
	c.executor.schedule = nil
	idle_test_expect(t, &c, .Invalid)
	c = idle_test_ready()
	c.protocol.handshake_complete = false
	idle_test_expect(t, &c, .Invalid)
	c = idle_test_ready()
	c.protocol.application.initialized = false
	idle_test_expect(t, &c, .Invalid)
	c = idle_test_ready()
	c.protocol.application.receive.initialized = false
	idle_test_expect(t, &c, .Invalid)
	for field in 0 ..< 7 {
		c = idle_test_ready()
		switch field {
		case 0:
			c.rx_used = -1
		case 1:
			c.rx_expected = len(c.rx_wire) + 1
		case 2:
			c.tx_size = len(c.tx_wire) + 1
		case 3:
			c.protocol.application.inbound_at = 1
		case 4:
			c.protocol.application.inbound_size = len(c.protocol.application.inbound) + 1
		case 5:
			c.protocol.application.post_used = -1
		case 6:
			c.protocol.application.post_expected = len(c.protocol.application.post_handshake) + 1
		}
		idle_test_expect(t, &c, .Invalid)
	}
}

@(test)
async_idle_pending_callbacks_and_protocol_work_are_busy :: proc(t: ^testing.T) {
	c := idle_test_ready()
	operation: net.Async_Operation
	handshake: Async_Handshake_Operation
	for field in 0 ..< 9 {
		c = idle_test_ready()
		switch field {
		case 0:
			c.handshake_op = &handshake
		case 1:
			c.read_op = &operation
		case 2:
			c.write_op = &operation
		case 3:
			c.close_op = &operation
		case 4:
			c.rx.pending = true
		case 5:
			c.tx.pending = true
		case 6:
			c.shutdown.pending = true
		case 7:
			c.queued = true
		case 8:
			c.tx_done = true
		}
		idle_test_expect(t, &c, .Busy)
	}
	c = idle_test_ready()
	c.protocol.phase = .Handshake_Pending
	c.protocol.handshake_complete = false
	c.protocol.application = {}
	idle_test_expect(t, &c, .Busy)
}

@(test)
async_idle_partial_plaintext_records_control_and_key_update_are_buffered :: proc(t: ^testing.T) {
	c := idle_test_ready()
	storage: [8]u8
	for field in 0 ..< 17 {
		c = idle_test_ready()
		switch field {
		case 0:
			c.protocol.application.inbound_size = 1
		case 1:
			c.protocol.application.post_used = 1
		case 2:
			c.protocol.application.post_expected = 4
		case 3:
			c.protocol.application.key_update_pending = true
		case 4:
			c.rx_used = 1
		case 5:
			c.rx_expected = 5
		case 6:
			c.rx_error = net.Connection_Error.Cancelled
		case 7:
			c.tx_kind = .Key_Update
		case 8:
			c.read_buffer = storage[:0]
		case 9:
			c.write_buffer = storage[:0]
		case 10:
			c.flight = storage[:0]
		case 11:
			c.hello_used = 1
		case 12:
			c.protocol.server_handshake_header_used = 1
		case 13:
			c.protocol.server_handshake_remaining = 1
		case 14:
			c.protocol.handshake_receive.initialized = true
		case 15:
			c.protocol.application.send.seq = AEAD_REKEY_SEQ[.AES_GCM_128] - 1
		case 16:
			c.protocol.application.receive.seq = AEAD_REKEY_SEQ[.AES_GCM_128]
		}
		idle_test_expect(t, &c, .Buffered)
	}
}

@(test)
async_idle_terminal_state_precedes_busy_and_never_means_callbacks_drained :: proc(t: ^testing.T) {
	c := idle_test_ready()
	for field in 0 ..< 10 {
		c = idle_test_ready()
		c.rx.pending = true
		switch field {
		case 0:
			c.closing = true
		case 1:
			c.transport_closing = true
		case 2:
			c.transport_closed = true
		case 3:
			c.protocol.phase = .Failed
		case 4:
			c.protocol.application.peer_closed = true
		case 5:
			c.failure = net.Connection_Error.Cancelled
		case 6:
			c.close_error = net.TCP_Send_Error.Timeout
		case 7:
			c.protocol.application.send.seq = AEAD_REKEY_SEQ[.AES_GCM_128]
		case 8:
			c.protocol.application.receive.seq = AEAD_ABORT_SEQ[.AES_GCM_128]
		case 9:
			c.write_failure = net.Connection_Error.Cancelled
		}
		idle_test_expect(t, &c, .Closed)
	}
}

@(test)
async_abandon_releases_a_client_without_io_scheduling_or_callbacks :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	blank: Async_Conn
	engine_async_abandon(nil)
	engine_async_abandon(&blank)
	testing.expect(t, !blank.abandoned)

	c := new(Async_Conn)
	defer free(c)
	c^ = idle_test_ready()
	c.allocator = mem.tracking_allocator(&track)
	c.flight = make([]u8, 512, c.allocator)
	for &b in c.flight {b = 0xa5}
	for &b in c.rx_plain[:64] {b = 0xa5}
	for &b in c.tx_wire[:64] {b = 0xa5}

	calls := 0
	count :: proc(op: ^net.Async_Operation) {(cast(^int)op.user_data)^ += 1}
	rop := net.Async_Operation{callback = count, user_data = &calls, kind = .Read, pending = true, _owner = c}
	wop := net.Async_Operation{callback = count, user_data = &calls, kind = .Write, pending = true, _owner = c}
	hop := Async_Handshake_Operation{callback = proc(_: ^Async_Handshake_Operation) {panic("handshake callback")}, pending = true}
	c.read_op, c.write_op, c.handshake_op = &rop, &wop, &hop
	c.rx.pending, c.tx.pending, c.tx_done = true, true, true

	engine_async_abandon(c)
	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect_value(t, len(track.bad_free_array), 0)
	testing.expect(t, raw_data(c.flight) == nil)
	testing.expect(t, mem.check_zero(c.rx_plain[:]) && mem.check_zero(c.tx_wire[:]) && mem.check_zero(c.rx_wire[:]))
	testing.expect(t, !c.protocol.application.initialized)
	testing.expect_value(t, calls, 0)
	testing.expect(t, !rop.pending && !wop.pending && !hop.pending)
	testing.expect(t, rop._owner == nil && wop._owner == nil)
	testing.expect(t, !c.rx.pending && !c.tx.pending && !c.shutdown.pending)
	testing.expect_value(t, async_idle_state(c), Async_Idle_State.Closed)

	api := async_connection(c)
	buffer: [8]u8
	late := net.Async_Operation{callback = count, user_data = &calls}
	testing.expect(t, net.async_read(api, &late, buffer[:]) == net.Connection_Error.Closed)
	testing.expect(t, net.async_write(api, &late, buffer[:]) == net.Connection_Error.Closed)
	testing.expect(t, net.async_close(api, &late) == net.Connection_Error.Closed)
	testing.expect(t, engine_async_handshake(c, &hop) == net.Connection_Error.Closed)
	testing.expect(t, !late.pending && !hop.pending)

	engine_async_abandon(c)
	async_pump(c)
	testing.expect_value(t, calls, 0)
	testing.expect_value(t, len(track.allocation_map), 0)
}

Matrix_Loop :: struct {
	stream: TCP_Test_Stream,
	taken:  int,
}

matrix_read :: proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {
	loop := cast(^Matrix_Loop)data
	tcp_test_run(&loop.stream)

	available := len(loop.stream.output) - loop.taken
	if available == 0 {
		return 0, net.Connection_Error.Peer_Closed
	}

	n := min(len(dst), available)
	copy(dst, loop.stream.output[loop.taken:loop.taken + n])
	loop.taken += n
	return n, {}
}

matrix_write :: proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
	loop := cast(^Matrix_Loop)data
	append(&loop.stream.input, ..src)
	tcp_test_wake(&loop.stream)
	tcp_test_run(&loop.stream)
	return len(src), {}
}

matrix_close :: proc(data: rawptr) -> net.Network_Error {
	return {}
}

Matrix_Case :: struct {
	suite:       Cipher_Suite,
	group:       Named_Group,
	ecdsa:       bool,
	unrestricted: bool,
	compatible_server: bool,
}

matrix_server_store :: proc(t: ^testing.T, ecdsa: bool) -> ^Certificate {
	if ecdsa {
		return mtls_store(
			t,
			#load("../../tests/testdata/credentials/p256-valid.pem"),
			#load("../../tests/testdata/credentials/p256.pem"),
		)
	}
	return mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
}

matrix_roots :: proc(roots: ^Cert_Pool, ecdsa: bool) {
	trust := #load("../../tests/testdata/mtls/root.pem")
	if ecdsa {
		trust = #load("../../tests/testdata/credentials/p256-valid.pem")
	}

	added, parsed := engine_cert_pool_parse(roots, trust)
	assert(added && parsed == nil)
}

matrix_connection :: proc(t: ^testing.T, entry: Matrix_Case, loc := #caller_location) {
	store := matrix_server_store(t, entry.ecdsa)
	defer certificate_destroy(store)

	roots: Cert_Pool
	matrix_roots(&roots, entry.ecdsa)
	defer cert_pool_destroy(&roots)

	loop := new(Matrix_Loop)
	defer free(loop)
	defer tcp_test_destroy(&loop.stream)

	audit := TCP_Test_Audit{backing = context.allocator}
	server := new(Server_Async_Conn)
	defer free(server)

	server_config := Server_Async_Config{certificates = {store}, current_time = time.now()}
	server_config.handshake = SERVER_HANDSHAKE_DEFAULT_CONFIG
	if !entry.compatible_server {
		server_config.handshake.offer = .Upstream
	}
	transport := net.Async_Connection{data = &loop.stream, submit = tcp_test_submit, cancel = tcp_test_cancel}
	executor := net.Async_Executor{data = &loop.stream, schedule = tcp_test_schedule}
	testing.expect_value(t, engine_server_async_server(server, transport, executor, server_config, {tcp_test_allocate, &audit}), Server_Async_Init_Error.None, loc)

	accepted: TCP_Test_Result
	accept := Server_Async_Handshake_Operation{callback = tcp_test_handshake, user_data = &accepted}
	testing.expect_value(t, engine_server_async_handshake(server, &accept), nil, loc)

	suites := [1]Cipher_Suite{entry.suite}
	groups := [1]Named_Group{entry.group}
	config := Config{server_name = "localhost", root_cas = roots.roots[:roots.count], offer = .Upstream}
	if entry.ecdsa {
		config.server_name = "synthetic.invalid"
	}
	if !entry.unrestricted {
		config._cipher_suites = suites[:]
		config._groups = groups[:]
	}

	conn := new(Conn)
	defer free(conn)
	wire := net.Connection{data = loop, read = matrix_read, write = matrix_write, close = matrix_close}
	testing.expect_value(t, engine_client(conn, wire, config), Client_Error.None, loc)

	established := engine_handshake(conn)
	testing.expect_value(t, established, nil, loc)
	if established != nil {
		testing.expectf(t, false, "handshake failed: %v / accept %v", established, accepted, loc = loc)
		engine_abort(conn)
		tcp_test_run(&loop.stream)
		return
	}

	tcp_test_run(&loop.stream)
	testing.expect_value(t, accepted.calls, 1, loc)
	testing.expect_value(t, accepted.error, nil, loc)

	state := connection_state(conn)
	testing.expect_value(t, state.handshake_complete, true, loc)
	testing.expect_value(t, state.version, VERSION_TLS_1_3, loc)
	testing.expect_value(t, server_async_connection_state(server).cipher_suite, state.cipher_suite, loc)
	if !entry.unrestricted {
		testing.expect_value(t, state.cipher_suite, entry.suite, loc)
		testing.expect_value(t, conn.server_parameters.group, entry.group, loc)
	}

	matrix_echo(t, conn, server, loop, "ping", "pong", loc)

	conn.application.send.seq = record_protection_limit(&conn.application.send) - 1
	server_async_keys(server).read.seq = conn.application.send.seq
	matrix_echo(t, conn, server, loop, "after update", "updated", loc)
	testing.expect_value(t, server_async_stats(server).received_key_updates, 1, loc)
	testing.expect_value(t, conn.application.send.seq < 4, true, loc)

	testing.expect_value(t, engine_close(conn), nil, loc)
	tcp_test_run(&loop.stream)

	closed: TCP_Test_Result
	closing := tcp_test_op(&closed)
	testing.expect_value(t, net.async_close(server_async_connection(server), &closing), nil, loc)
	tcp_test_run(&loop.stream)
	testing.expect_value(t, closed.calls, 1, loc)
	testing.expect_value(t, audit.live, 0, loc)
}

matrix_echo :: proc(
	t: ^testing.T,
	conn: ^Conn,
	server: ^Server_Async_Conn,
	loop: ^Matrix_Loop,
	request, response: string,
	loc := #caller_location,
) {
	written, write_error := engine_write(conn, transmute([]u8)request)
	testing.expect_value(t, write_error, nil, loc)
	testing.expect_value(t, written, len(request), loc)

	storage: [64]u8
	received: TCP_Test_Result
	reading := tcp_test_op(&received)
	testing.expect_value(t, net.async_read(server_async_connection(server), &reading, storage[:]), nil, loc)
	tcp_test_run(&loop.stream)
	testing.expect_value(t, received.calls, 1, loc)
	testing.expect_value(t, string(storage[:received.count]), request, loc)

	sent: TCP_Test_Result
	sending := tcp_test_op(&sent)
	testing.expect_value(t, net.async_write(server_async_connection(server), &sending, transmute([]u8)response), nil, loc)
	tcp_test_run(&loop.stream)
	testing.expect_value(t, sent.calls, 1, loc)

	answer: [64]u8
	count, read_error := engine_read(conn, answer[:])
	testing.expect_value(t, read_error, nil, loc)
	testing.expect_value(t, string(answer[:count]), response, loc)
}

@(test)
engine_matrix_every_suite_over_every_group :: proc(t: ^testing.T) {
	for suite in CIPHER_SUITES {
		for group in SUPPORTED_GROUPS {
			matrix_connection(t, {suite = suite, group = group})
		}
	}
}

@(test)
engine_matrix_default_server_takes_every_suite :: proc(t: ^testing.T) {
	for suite in CIPHER_SUITES {
		for group in ([]Named_Group{.X25519, .Secp256r1}) {
			matrix_connection(t, {suite = suite, group = group, compatible_server = true})
		}
	}
}

@(test)
engine_matrix_ecdsa_credential_and_unrestricted_offer :: proc(t: ^testing.T) {
	for suite in CIPHER_SUITES {
		matrix_connection(t, {suite = suite, group = .X25519, ecdsa = true})
	}

	matrix_connection(t, {unrestricted = true})
}

Matrix_Pipe :: struct {
	client, server:             TCP_Test_Stream,
	client_taken, server_taken: int,
}

matrix_pump :: proc(pipe: ^Matrix_Pipe) {
	for {
		tcp_test_run(&pipe.client)
		tcp_test_run(&pipe.server)

		moved := false
		if len(pipe.client.output) > pipe.client_taken {
			append(&pipe.server.input, ..pipe.client.output[pipe.client_taken:])
			pipe.client_taken = len(pipe.client.output)
			tcp_test_wake(&pipe.server)
			moved = true
		}

		if len(pipe.server.output) > pipe.server_taken {
			append(&pipe.client.input, ..pipe.server.output[pipe.server_taken:])
			pipe.server_taken = len(pipe.server.output)
			tcp_test_wake(&pipe.client)
			moved = true
		}

		if !moved && pipe.client.at == len(pipe.client.work) && pipe.server.at == len(pipe.server.work) {
			return
		}
	}
}

Matrix_Async_Result :: struct {
	calls: int,
	error: net.Network_Error,
	cause: Error,
}

matrix_async_handshake_done :: proc(op: ^Async_Handshake_Operation) {
	result := cast(^Matrix_Async_Result)op.user_data
	result.calls += 1
	result.error = op.err
	result.cause = op.result
}

matrix_async_transfer :: proc(t: ^testing.T, pipe: ^Matrix_Pipe, from, to: net.Async_Connection, text: string, loc := #caller_location) {
	sent, received: TCP_Test_Result
	sending, receiving := tcp_test_op(&sent), tcp_test_op(&received)
	storage: [64]u8

	testing.expect_value(t, net.async_read(to, &receiving, storage[:]), nil, loc)
	testing.expect_value(t, net.async_write(from, &sending, transmute([]u8)text), nil, loc)
	matrix_pump(pipe)
	testing.expect_value(t, sent.calls, 1, loc)
	testing.expect_value(t, sent.error, nil, loc)
	testing.expect_value(t, received.calls, 1, loc)
	testing.expect_value(t, string(storage[:received.count]), text, loc)
}

matrix_async_connection :: proc(t: ^testing.T, suite: Cipher_Suite, group: Named_Group, loc := #caller_location) {
	store := matrix_server_store(t, false)
	defer certificate_destroy(store)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)

	pipe := new(Matrix_Pipe)
	defer free(pipe)
	defer tcp_test_destroy(&pipe.client)
	defer tcp_test_destroy(&pipe.server)

	audit := TCP_Test_Audit{backing = context.allocator}
	server := new(Server_Async_Conn)
	defer free(server)

	server_config := Server_Async_Config{certificates = {store}, current_time = time.now()}
	server_config.handshake = SERVER_HANDSHAKE_DEFAULT_CONFIG
	server_config.handshake.offer = .Upstream
	server_transport := net.Async_Connection{data = &pipe.server, submit = tcp_test_submit, cancel = tcp_test_cancel}
	server_executor := net.Async_Executor{data = &pipe.server, schedule = tcp_test_schedule}
	testing.expect_value(t, engine_server_async_server(server, server_transport, server_executor, server_config, {tcp_test_allocate, &audit}), Server_Async_Init_Error.None, loc)

	accepted: TCP_Test_Result
	accept := Server_Async_Handshake_Operation{callback = tcp_test_handshake, user_data = &accepted}
	testing.expect_value(t, engine_server_async_handshake(server, &accept), nil, loc)

	suites := [1]Cipher_Suite{suite}
	groups := [1]Named_Group{group}
	config := Config {
		server_name   = "localhost",
		root_cas      = roots.roots[:roots.count],
		offer         = .Upstream,
		_cipher_suites = suites[:],
		_groups        = groups[:],
	}

	conn := new(Async_Conn)
	defer free(conn)
	client_transport := net.Async_Connection{data = &pipe.client, submit = tcp_test_submit, cancel = tcp_test_cancel}
	client_executor := net.Async_Executor{data = &pipe.client, schedule = tcp_test_schedule}
	testing.expect_value(t, engine_async_client(conn, client_transport, client_executor, config), Client_Error.None, loc)

	connected: Matrix_Async_Result
	connect := Async_Handshake_Operation{callback = matrix_async_handshake_done, user_data = &connected}
	testing.expect_value(t, engine_async_handshake(conn, &connect), nil, loc)
	matrix_pump(pipe)

	testing.expect_value(t, connected.calls, 1, loc)
	testing.expectf(t, connected.error == nil, "%v over %v: %v", suite, group, connected.cause, loc = loc)
	testing.expect_value(t, accepted.calls, 1, loc)
	testing.expect_value(t, accepted.error, nil, loc)
	if connected.error == nil && accepted.error == nil {
		testing.expect_value(t, connection_state(&conn.protocol).cipher_suite, suite, loc)
		testing.expect_value(t, server_async_connection_state(server).cipher_suite, suite, loc)
		testing.expect_value(t, conn.protocol.server_parameters.group, group, loc)

		matrix_async_transfer(t, pipe, async_connection(conn), server_async_connection(server), "from the client", loc)
		matrix_async_transfer(t, pipe, server_async_connection(server), async_connection(conn), "from the server", loc)
	}

	client_closed, server_closed: TCP_Test_Result
	client_closing, server_closing := tcp_test_op(&client_closed), tcp_test_op(&server_closed)
	testing.expect_value(t, net.async_close(async_connection(conn), &client_closing), nil, loc)
	matrix_pump(pipe)
	testing.expect_value(t, net.async_close(server_async_connection(server), &server_closing), nil, loc)
	matrix_pump(pipe)
	testing.expect_value(t, client_closed.calls, 1, loc)
	testing.expect_value(t, server_closed.calls, 1, loc)
	testing.expect_value(t, audit.live, 0, loc)
}

@(test)
engine_matrix_async_client_every_suite_over_every_group :: proc(t: ^testing.T) {
	for suite in CIPHER_SUITES {
		for group in SUPPORTED_GROUPS {
			matrix_async_connection(t, suite, group)
		}
	}
}

write_split_conn :: proc(stream: ^TCP_Test_Stream) -> ^Async_Conn {
	c := new(Async_Conn)
	c^ = idle_test_ready()
	c.transport = {data = stream, submit = tcp_test_submit, cancel = tcp_test_cancel}
	c.executor = {data = stream, schedule = tcp_test_schedule}
	c.allocator = context.allocator
	c.protocol.defer_key_updates = true
	c.rx = {callback = async_receive_done, user_data = c}
	c.tx = {callback = async_send_done, user_data = c}
	c.shutdown = {callback = async_shutdown_done, user_data = c}
	return c
}

write_split_peer :: proc() -> (peer_send, peer_receive: Record_Protection) {
	record_protection_init(&peer_send, [16]u8{}, [12]u8{})
	record_protection_init(&peer_receive, [16]u8{}, [12]u8{})
	return
}

write_split_read :: proc(t: ^testing.T, c: ^Async_Conn, stream: ^TCP_Test_Stream, want: string, want_error: net.Network_Error, loc := #caller_location) {
	result: TCP_Test_Result
	op := tcp_test_op(&result)
	storage: [64]u8
	testing.expect_value(t, net.async_read(async_connection(c), &op, storage[:]), nil, loc)
	tcp_test_run(stream)
	testing.expect_value(t, result.calls, 1, loc)
	testing.expect_value(t, result.error, want_error, loc)
	testing.expect_value(t, string(storage[:result.count]), want, loc)
}

write_split_close :: proc(t: ^testing.T, c: ^Async_Conn, stream: ^TCP_Test_Stream, loc := #caller_location) {
	closed: TCP_Test_Result
	closing := tcp_test_op(&closed)
	testing.expect_value(t, net.async_close(async_connection(c), &closing), nil, loc)
	tcp_test_run(stream)
	testing.expect_value(t, closed.calls, 1, loc)
	testing.expect_value(t, stream.close_calls, 1, loc)
}

write_split_torn :: proc(
	t: ^testing.T,
	tear: proc(c: ^Async_Conn, stream: ^TCP_Test_Stream, op: ^net.Async_Operation),
	want: net.Network_Error,
	deadline: time.Tick,
	loc := #caller_location,
) {
	stream := new(TCP_Test_Stream)
	defer free(stream)
	defer tcp_test_destroy(stream)
	stream.hold_write = true
	c := write_split_conn(stream)
	defer free(c)
	api := async_connection(c)
	peer_send, peer_receive := write_split_peer()

	upload := make([]u8, MAX_PLAINTEXT_SIZE + 100)
	defer delete(upload)
	written: TCP_Test_Result
	writing := tcp_test_op(&written)
	testing.expect_value(t, net.async_write(api, &writing, upload, deadline), nil, loc)
	tcp_test_run(stream)
	tcp_test_send(stream)
	tcp_test_run(stream)
	testing.expect(t, stream.write != nil, loc = loc)

	read: TCP_Test_Result
	reading := tcp_test_op(&read)
	storage: [64]u8
	testing.expect_value(t, net.async_read(api, &reading, storage[:]), nil, loc)
	tcp_test_run(stream)

	tear(c, stream, &writing)
	tcp_test_run(stream)
	testing.expect_value(t, written.calls, 1, loc)
	testing.expect_value(t, written.error, want, loc)
	testing.expect_value(t, written.count, MAX_PLAINTEXT_SIZE, loc)
	testing.expect_value(t, read.calls, 0, loc)

	tcp_test_record(stream, &peer_send, .Application_Data, transmute([]u8)string("413 too large"))
	tcp_test_record(stream, &peer_send, .Application_Data, transmute([]u8)string("goodbye"))
	tcp_test_record(stream, &peer_send, .Alert, []u8{1, 0})
	tcp_test_run(stream)
	testing.expect_value(t, read.calls, 1, loc)
	testing.expect_value(t, read.error, nil, loc)
	testing.expect_value(t, string(storage[:read.count]), "413 too large", loc)
	write_split_read(t, c, stream, "goodbye", nil, loc)
	write_split_read(t, c, stream, "", net.Connection_Error.Peer_Closed, loc)

	plain: [MAX_CIPHERTEXT_SIZE]u8
	first_size := RECORD_HEADER_SIZE + MAX_PLAINTEXT_SIZE + 1 + GCM_TAG_SIZE
	testing.expect(t, len(stream.output) > first_size, loc = loc)
	_, first, open_error := engine_record_open(&peer_receive, plain[:], stream.output[:first_size])
	testing.expect_value(t, open_error, nil, loc)
	testing.expect_value(t, len(first), MAX_PLAINTEXT_SIZE, loc)
	sent := len(stream.output)

	again: TCP_Test_Result
	retry := tcp_test_op(&again)
	testing.expect_value(t, net.async_write(api, &retry, upload[:1]), want, loc)
	testing.expect_value(t, again.calls, 0, loc)
	_, lost := engine_async_failure(c).(net.Network_Error)
	testing.expectf(t, lost, "the failure is the transport's: %v", engine_async_failure(c), loc = loc)
	write_split_close(t, c, stream, loc)
	testing.expect_value(t, len(stream.output), sent, loc)
}

@(test)
async_write_cancel_mid_record_keeps_reading :: proc(t: ^testing.T) {
	write_split_torn(t, proc(c: ^Async_Conn, _: ^TCP_Test_Stream, op: ^net.Async_Operation) {
		cancelled := net.async_cancel(async_connection(c), op)
		assert(cancelled == nil)
	}, net.Connection_Error.Cancelled, {})
}

@(test)
async_write_timeout_mid_record_keeps_reading :: proc(t: ^testing.T) {
	write_split_torn(t, proc(_: ^Async_Conn, stream: ^TCP_Test_Stream, _: ^net.Async_Operation) {
		stream.max_write = 7
		stream.write_error = net.TCP_Send_Error.Timeout
		tcp_test_send(stream)
	}, net.TCP_Send_Error.Timeout, time.tick_add(time.tick_now(), time.Minute))
}

@(test)
async_write_failure_refuses_writes_and_closes_silently :: proc(t: ^testing.T) {
	stream := new(TCP_Test_Stream)
	defer free(stream)
	defer tcp_test_destroy(stream)
	stream.hold_write = true
	c := write_split_conn(stream)
	defer free(c)
	api := async_connection(c)

	written: TCP_Test_Result
	writing := tcp_test_op(&written)
	testing.expect_value(t, net.async_write(api, &writing, transmute([]u8)string("request body")), nil)
	tcp_test_run(stream)
	testing.expect_value(t, net.async_cancel(api, &writing), nil)
	tcp_test_run(stream)
	testing.expect_value(t, written.calls, 1)
	testing.expect_value(t, written.error, net.Network_Error(net.Connection_Error.Cancelled))
	testing.expect_value(t, written.count, 0)
	testing.expect_value(t, len(stream.output), 1)
	testing.expect(t, !c.protocol.application.key_update_pending)

	again: TCP_Test_Result
	retry := tcp_test_op(&again)
	testing.expect_value(t, net.async_write(api, &retry, transmute([]u8)string("more")), net.Connection_Error.Cancelled)
	testing.expect_value(t, again.calls, 0)
	testing.expect_value(t, async_idle_state(c), Async_Idle_State.Closed)

	c.protocol.application.key_update_pending = true
	stream.hold_write = false
	stream.write_error, stream.max_write = nil, 0
	write_split_close(t, c, stream)
	testing.expect_value(t, len(stream.output), 1)
}

@(test)
async_read_failure_still_fails_both_directions :: proc(t: ^testing.T) {
	stream := new(TCP_Test_Stream)
	defer free(stream)
	defer tcp_test_destroy(stream)
	stream.hold_write = true
	c := write_split_conn(stream)
	defer free(c)
	api := async_connection(c)
	peer_send, _ := write_split_peer()

	written: TCP_Test_Result
	writing := tcp_test_op(&written)
	testing.expect_value(t, net.async_write(api, &writing, transmute([]u8)string("request")), nil)
	read: TCP_Test_Result
	reading := tcp_test_op(&read)
	storage: [64]u8
	testing.expect_value(t, net.async_read(api, &reading, storage[:]), nil)
	tcp_test_run(stream)

	tcp_test_record(stream, &peer_send, .Application_Data, transmute([]u8)string("response"))
	stream.input[len(stream.input) - 1] ~= 1
	tcp_test_run(stream)
	failed := net.Network_Error(net.Connection_Error.Protocol_Failed)
	testing.expect_value(t, read.calls, 1)
	testing.expect_value(t, read.error, failed)
	testing.expect_value(t, written.calls, 1)
	testing.expect_value(t, written.error, failed)
	_, unopened := engine_async_failure(c).(Record_Error)
	testing.expectf(t, unopened, "the failure is a record that did not open: %v", engine_async_failure(c))

	again: TCP_Test_Result
	retry := tcp_test_op(&again)
	testing.expect(t, net.async_read(api, &retry, storage[:]) != nil)
	testing.expect(t, net.async_write(api, &retry, storage[:1]) != nil)
	testing.expect_value(t, again.calls, 0)
	write_split_close(t, c, stream)
}

@(test)
async_fatal_error_delivers_buffered_plaintext_first :: proc(t: ^testing.T) {
	stream := new(TCP_Test_Stream)
	defer free(stream)
	defer tcp_test_destroy(stream)
	stream.hold_write = true
	c := write_split_conn(stream)
	defer free(c)
	api := async_connection(c)
	state := &c.protocol.application

	size, seal_error := engine_record_seal(&state.send, c.tx_wire[:], .Handshake, []u8{24, 0, 0, 1, 0})
	testing.expect_value(t, seal_error, nil)
	async_send_start(c, .Key_Update, size, {})
	state.inbound_size = copy(state.inbound[:], "buffered")
	state.inbound_at = 0

	stream.max_write = 3
	stream.write_error = net.TCP_Send_Error.Timeout
	tcp_test_send(stream)
	read: TCP_Test_Result
	reading := tcp_test_op(&read)
	storage: [64]u8
	testing.expect_value(t, net.async_read(api, &reading, storage[:]), nil)
	tcp_test_run(stream)
	testing.expect_value(t, read.calls, 1)
	testing.expect_value(t, read.error, nil)
	testing.expect_value(t, string(storage[:read.count]), "buffered")

	again: TCP_Test_Result
	retry := tcp_test_op(&again)
	testing.expect_value(t, net.async_read(api, &retry, storage[:]), net.TCP_Send_Error.Timeout)
	testing.expect_value(t, again.calls, 0)
	write_split_close(t, c, stream)
}

Early_Alert_Case :: struct {
	description: u8,
	expected:    Error,
}

EARLY_ALERT_CASES := [?]Early_Alert_Case {
	{120, Protocol_Error.No_Application_Protocol},
	{40, Protocol_Error.Handshake_Failure},
}

@(test)
async_handshake_alert_before_server_hello_keeps_its_meaning :: proc(t: ^testing.T) {
	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)
	for entry in EARLY_ALERT_CASES {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		conn := new(Async_Conn)
		defer free(conn)
		transport := net.Async_Connection{data = &stream, submit = tcp_test_submit, cancel = tcp_test_cancel}
		executor := net.Async_Executor{data = &stream, schedule = tcp_test_schedule}
		config := Config {
			server_name = "fixture.invalid",
			root_cas    = roots.roots[:roots.count],
			offer       = .Upstream,
		}
		testing.expect_value(t, engine_async_client(conn, transport, executor, config), Client_Error.None)
		append(&stream.input, 21, 3, 3, 0, 2, 2, entry.description)
		result: Matrix_Async_Result
		op := Async_Handshake_Operation {
			callback  = matrix_async_handshake_done,
			user_data = &result,
		}
		testing.expect_value(t, engine_async_handshake(conn, &op), nil)
		tcp_test_run(&stream)
		testing.expect_value(t, result.calls, 1)
		testing.expect_value(t, result.cause, Error(peer_alert_error(2, entry.description)))
		testing.expect_value(t, socket_handshake_error(result.cause), entry.expected)
		testing.expect_value(t, async_failure(conn), entry.expected)
		testing.expect(t, len(stream.output) > 5)
		if len(stream.output) > 5 {
			testing.expect_value(t, len(stream.output), 5 + int(hello_u16(stream.output[:], 3)))
		}
		engine_async_abandon(conn)
		tcp_test_run(&stream)
	}
}

@(test)
async_handshake_explicit_deadline_governs :: proc(t: ^testing.T) {
	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)
	Case :: struct {
		timeout:     time.Duration,
		after:       time.Duration,
		at_deadline: bool,
		span:        time.Duration,
	}
	cases := [?]Case {
		{0, time.Minute, true, 0},
		{time.Second, time.Minute, false, time.Second},
		{0, 0, false, 10 * time.Second},
	}
	for c in cases {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		conn := new(Async_Conn)
		defer free(conn)
		transport := net.Async_Connection{data = &stream, submit = tcp_test_submit, cancel = tcp_test_cancel}
		executor := net.Async_Executor{data = &stream, schedule = tcp_test_schedule}
		config := Config {
			server_name       = "fixture.invalid",
			root_cas          = roots.roots[:roots.count],
			handshake_timeout = c.timeout,
		}
		testing.expect_value(t, engine_async_client(conn, transport, executor, config), Client_Error.None)
		result: Matrix_Async_Result
		op := Async_Handshake_Operation {
			callback  = matrix_async_handshake_done,
			user_data = &result,
		}
		before := time.now()
		deadline := time.time_add(before, c.after) if c.after > 0 else time.Time{}
		testing.expect_value(t, engine_async_handshake(conn, &op, deadline), nil)
		after := time.now()
		ends := conn.handshake_deadline
		if c.at_deadline {
			testing.expectf(t, ends == deadline, "timeout %v, deadline in %v: the handshake ends at %v, not %v", c.timeout, c.after, ends, deadline)
		} else {
			earliest, latest := time.time_add(before, c.span), time.time_add(after, c.span)
			testing.expectf(t, time.diff(earliest, ends) >= 0 && time.diff(ends, latest) >= 0, "timeout %v, deadline in %v: the handshake ends at %v, outside [%v, %v]", c.timeout, c.after, ends, earliest, latest)
		}
		engine_async_abandon(conn)
		tcp_test_run(&stream)
	}
}

@(test)
client_connections_share_the_system_roots :: proc(t: ^testing.T) {
	backing: [1]^x509.Certificate
	no_roots := backing[:0]
	testing.expect(t, raw_data(no_roots) != nil)
	config := Config {
		server_name = "example.com",
		root_cas    = no_roots,
	}
	first, first_roots, first_err := client_trust(config, context.allocator)
	if first_err == .Missing_Trust_Roots {
		if trust_store_required() {
			testing.expect(t, false, "no system trust store, and CI (or ASYNC_STRICT / ASYNC_REQUIRE_INTEROP) requires one")
			return
		}
		log.info("Skipping: this system has no trust store")
		return
	}
	testing.expect_value(t, first_err, Client_Error.None)
	second, second_roots, second_err := client_trust(config, context.allocator)
	testing.expect_value(t, second_err, Client_Error.None)

	testing.expect(t, first_roots == &system_roots_cache.pool)
	testing.expect(t, second_roots == first_roots)
	testing.expect(t, raw_data(first.root_cas) == raw_data(second.root_cas))
	testing.expect(t, len(first.root_cas) == system_roots_cache.pool.count)
	testing.expect_value(t, system_roots_cache.loads, 1)

	conn: Conn
	conn.config = first
	conn.system_roots = first_roots
	system_roots_release(&conn)
	testing.expect(t, conn.config.root_cas == nil)
	testing.expect(t, conn.system_roots == nil)
	testing.expect(t, system_roots_cache.pool.count == len(second.root_cas))
	testing.expect(t, second.root_cas[0] == &system_roots_cache.pool.certificates[0])
}

@(test)
async_client_offers_tls13_only :: proc(t: ^testing.T) {
	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	conn := new(Async_Conn)
	defer free(conn)
	transport := net.Async_Connection{data = &stream, submit = tcp_test_submit, cancel = tcp_test_cancel}
	executor := net.Async_Executor{data = &stream, schedule = tcp_test_schedule}
	config := Config {
		server_name = "fixture.invalid",
		root_cas    = roots.roots[:roots.count],
	}
	testing.expect_value(t, engine_async_client(conn, transport, executor, config), Client_Error.None)
	testing.expect(t, conn.protocol.tls13_only)
	append(&stream.input, 21, 3, 3, 0, 2, 2, 40)
	result: Matrix_Async_Result
	op := Async_Handshake_Operation {
		callback  = matrix_async_handshake_done,
		user_data = &result,
	}
	testing.expect_value(t, engine_async_handshake(conn, &op), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, result.calls, 1)
	testing.expect(t, len(stream.output) > RECORD_HEADER_SIZE)
	if len(stream.output) > RECORD_HEADER_SIZE {
		hello := stream.output[RECORD_HEADER_SIZE:]
		layout, valid := client_hello_layout_decode(hello)
		testing.expect(t, valid)
		testing.expect(t, client_hello_layout_has_cipher(hello, layout, u16(Cipher_Suite.TLS_AES_128_GCM_SHA256)))
		testing.expect(t, !client_hello_layout_has_cipher(hello, layout, 0xc02f))
		testing.expect(t, !client_hello_layout_has_cipher(hello, layout, 0xc02b))
	}
	engine_async_abandon(conn)
	tcp_test_run(&stream)

	blocking := new(Conn)
	defer free(blocking)
	blocking.phase = .Handshake_Pending
	blocking.config = config
	testing.expect_value(t, engine_client_hello_prepare(blocking), nil)
	wire := blocking.client_hello[:blocking.client_hello_size]
	layout, valid := client_hello_layout_decode(wire)
	testing.expect(t, valid && client_hello_layout_has_cipher(wire, layout, 0xc02f))
}

useless_test_flood :: proc(stream: ^TCP_Test_Stream, peer_send: ^Record_Protection, count: int) {
	for i in 0 ..< count {
		if i % 2 == 0 {
			tcp_test_record(stream, peer_send, .Application_Data, nil)
		} else {
			tcp_test_record(stream, peer_send, .Alert, []u8{1, 90})
		}
	}
}

@(test)
async_read_accepts_useless_records_up_to_the_cap :: proc(t: ^testing.T) {
	stream := new(TCP_Test_Stream)
	defer free(stream)
	defer tcp_test_destroy(stream)
	c := write_split_conn(stream)
	defer free(c)
	peer_send, _ := write_split_peer()

	useless_test_flood(stream, &peer_send, MAX_NON_APPLICATION_RECORDS)
	tcp_test_record(stream, &peer_send, .Application_Data, transmute([]u8)string("first"))
	write_split_read(t, c, stream, "first", nil)
	useless_test_flood(stream, &peer_send, MAX_NON_APPLICATION_RECORDS)
	tcp_test_record(stream, &peer_send, .Application_Data, transmute([]u8)string("second"))
	write_split_read(t, c, stream, "second", nil)
	write_split_close(t, c, stream)
}

@(test)
async_read_fails_past_the_useless_record_cap :: proc(t: ^testing.T) {
	stream := new(TCP_Test_Stream)
	defer free(stream)
	defer tcp_test_destroy(stream)
	c := write_split_conn(stream)
	defer free(c)
	peer_send, _ := write_split_peer()

	useless_test_flood(stream, &peer_send, MAX_NON_APPLICATION_RECORDS + 1)
	tcp_test_record(stream, &peer_send, .Application_Data, transmute([]u8)string("late"))
	write_split_read(t, c, stream, "", net.Connection_Error.Protocol_Failed)
	testing.expect_value(t, engine_async_failure(c), Error(io.Error.No_Progress))
	write_split_close(t, c, stream)
}

post_test_ticket :: proc() -> [18]u8 {
	return {4, 0, 0, 14, 0, 0, 0, 60, 1, 2, 3, 4, 0, 0, 1, 0xaa, 0, 0}
}

@(test)
client_post_handshake_message_matrix :: proc(t: ^testing.T) {
	ticket := post_test_ticket()
	oversized := MAX_NEW_SESSION_TICKET_BODY_SIZE + 1
	two_updates := [?]u8{24, 0, 0, 1, 0, 24, 0, 0, 1, 0}
	short_ticket := [?]u8{4, 0, 0, 12, 0, 0, 0, 60, 1, 2, 3, 4, 0, 0, 1, 0xaa}
	cases := []struct {
		name:    string,
		content: []u8,
		want:    Error,
	} {
		{"KeyUpdate request_update 2", {24, 0, 0, 1, 2}, .Invalid_Post_Handshake},
		{"KeyUpdate of two bytes", {24, 0, 0, 2, 0, 0}, .Invalid_Post_Handshake},
		{"two KeyUpdates in one record", two_updates[:], .Record_Boundary_Violation},
		{"certificate_request", {13, 0, 0, 0}, .Invalid_Post_Handshake},
		{"unknown type 99", {99, 0, 0, 0}, .Invalid_Post_Handshake},
		{"ticket body of 12 bytes", short_ticket[:], .Invalid_Post_Handshake},
		{"ticket over the cap", {4, u8(oversized >> 16), u8(oversized >> 8), u8(oversized)}, .Post_Handshake_Oversized},
		{"ticket", ticket[:], nil},
	}
	for c in cases {
		conn := new(Conn)
		defer free(conn)
		got := application_post_handshake(conn, c.content)
		testing.expectf(t, got == c.want, "%s: got %v, want %v", c.name, got, c.want)
	}
}

@(test)
client_post_handshake_takes_a_ticket_split_across_records :: proc(t: ^testing.T) {
	ticket := post_test_ticket()
	for split in 1 ..< len(ticket) {
		conn := new(Conn)
		defer free(conn)
		testing.expect_value(t, application_post_handshake(conn, ticket[:split]), nil)
		testing.expectf(t, conn.application.post_used == split, "split %d: buffered %d", split, conn.application.post_used)
		testing.expect_value(t, application_post_handshake(conn, ticket[split:]), nil)
		testing.expect_value(t, conn.application.post_used, 0)
	}
}

@(test)
socket_client_drops_a_ticket :: proc(t: ^testing.T) {
	ticket := post_test_ticket()
	whole := new(Conn)
	defer free(whole)
	whole.upstream_client = true
	testing.expect_value(t, application_post_handshake(whole, ticket[:]), nil)
	testing.expect_value(t, whole.application.post_used, 0)

	split := new(Conn)
	defer free(split)
	split.upstream_client = true
	testing.expect_value(t, application_post_handshake(split, ticket[:8]), nil)
	testing.expect_value(t, application_post_handshake(split, ticket[8:]), nil)
	testing.expect_value(t, split.application.post_used, 0)

	update := new(Conn)
	defer free(update)
	update.upstream_client = true
	cut := [?]u8{24, 0, 0, 1}
	testing.expect_value(t, application_post_handshake(update, cut[:]), Error(.Record_Boundary_Violation))
}

@(test)
async_read_refuses_change_cipher_spec_after_the_handshake :: proc(t: ^testing.T) {
	stream := new(TCP_Test_Stream)
	defer free(stream)
	defer tcp_test_destroy(stream)
	c := write_split_conn(stream)
	defer free(c)
	tcp_test_plain(stream, .Change_Cipher_Spec, []u8{1})
	write_split_read(t, c, stream, "", net.Connection_Error.Protocol_Failed)
	testing.expect_value(t, engine_async_failure(c), Error(.Unexpected_Content_Type))
	write_split_close(t, c, stream)
}

key_update_spam_read :: proc(upstream: bool, key_updates: int) -> (received: int, data: string, err: Error) {
	secrets, peer_secrets: Connection_Secrets
	defer clear_connection_secrets(&secrets)
	defer clear_connection_secrets(&peer_secrets)
	internal_test_secrets(&secrets, true)
	internal_test_secrets(&peer_secrets, true)
	peer: Record_Protection
	record_protection_init(&peer, &peer_secrets.server_aead)

	input: [dynamic]u8
	defer delete(input)
	wire: [RECORD_HEADER_SIZE + 64]u8
	for _ in 0 ..< key_updates {
		n, e := engine_record_seal(&peer, wire[:], .Handshake, []u8{u8(Handshake_Type.Key_Update), 0, 0, 1, 0})
		assert(e == nil)
		append(&input, ..wire[:n])
		update_connection_secret(&peer_secrets, false)
		record_protection_init(&peer, &peer_secrets.server_aead)
	}
	n, e := engine_record_seal(&peer, wire[:], .Application_Data, []u8{'o', 'k'})
	assert(e == nil)
	append(&input, ..wire[:n])

	conn := new(Conn)
	defer free(conn)
	defer application_clear(&conn.application)
	conn.upstream_client = upstream
	application_init(&conn.application, &secrets)
	transport := Bytes_Test_Transport {
		input = input[:],
	}
	bytes_test_conn(conn, &transport)
	@(static) storage: [8]u8
	received, err = application_read_records(conn, storage[:])
	return received, string(storage[:received]), err
}

@(test)
blocking_read_counts_key_updates_as_non_advancing_records :: proc(t: ^testing.T) {
	for upstream in ([?]bool{false, true}) {
		limit := UPSTREAM_MAX_USELESS_RECORDS if upstream else MAX_NON_APPLICATION_RECORDS
		received, data, err := key_update_spam_read(upstream, limit - 1)
		testing.expectf(t, err == nil && received == 2 && data == "ok", "upstream=%v: %v %v", upstream, received, err)
		received, _, err = key_update_spam_read(upstream, limit)
		testing.expectf(t, err == Error(io.Error.No_Progress) && received == 0, "upstream=%v: %v %v", upstream, received, err)
	}
}

@(test)
async_client_asks_the_peer_to_rekey_at_the_bound :: proc(t: ^testing.T) {
	stream := new(TCP_Test_Stream)
	defer free(stream)
	defer tcp_test_destroy(stream)
	c := write_split_conn(stream)
	defer free(c)
	defer application_clear(&c.protocol.application)
	internal_test_secrets(&c.protocol.application.secrets, true)
	peer_send, peer_receive := write_split_peer()
	limit := record_protection_limit(&c.protocol.application.receive)
	c.protocol.application.receive.seq = limit - 2
	peer_send.seq = limit - 2

	tcp_test_record(stream, &peer_send, .Application_Data, transmute([]u8)string("one"))
	at := len(stream.output)
	write_split_read(t, c, stream, "one", nil)
	testing.expect_value(t, len(stream.output), at)

	tcp_test_record(stream, &peer_send, .Application_Data, transmute([]u8)string("two"))
	write_split_read(t, c, stream, "two", nil)
	testing.expect(t, len(stream.output) > at, "no KeyUpdate sent")
	plain: [128]u8
	kind, body, e := engine_record_open(&peer_receive, plain[:], stream.output[at:])
	testing.expect_value(t, e, nil)
	testing.expect_value(t, kind, TLS_Content_Type.Handshake)
	testing.expect_value(t, string(body), "\x18\x00\x00\x01\x01")

	at = len(stream.output)
	tcp_test_record_past_limit(stream, &peer_send, .Application_Data, transmute([]u8)string("three"))
	write_split_read(t, c, stream, "three", nil)
	testing.expect_value(t, len(stream.output), at)
	write_split_close(t, c, stream)
}

@(test)
blocking_client_asks_the_peer_to_rekey_at_the_bound :: proc(t: ^testing.T) {
	secrets, peer_secrets: Connection_Secrets
	defer clear_connection_secrets(&secrets)
	defer clear_connection_secrets(&peer_secrets)
	internal_test_secrets(&secrets, true)
	internal_test_secrets(&peer_secrets, true)
	peer, receiver: Record_Protection
	record_protection_init(&peer, &peer_secrets.server_aead)
	record_protection_init(&receiver, &peer_secrets.client_aead)
	limit := record_protection_limit(&peer)
	peer.seq = limit - 2

	input: [dynamic]u8
	defer delete(input)
	wire: [RECORD_HEADER_SIZE + 64]u8
	for message in ([?]string{"one", "two"}) {
		n, e := engine_record_seal(&peer, wire[:], .Application_Data, transmute([]u8)message)
		assert(e == nil)
		append(&input, ..wire[:n])
	}

	state := Alert_Test_Transport{input = input[:]}
	defer delete(state.written)
	conn := new(Conn)
	defer free(conn)
	defer application_clear(&conn.application)
	application_init(&conn.application, &secrets)
	conn.application.receive.seq = limit - 2
	conn.phase = .Established
	conn.handshake_complete = true
	conn.transport = {
		data               = &state,
		read               = alert_test_read,
		write              = alert_test_write,
		close              = early_alert_close,
		set_read_deadline  = early_alert_deadline,
		set_write_deadline = early_alert_deadline,
	}

	buffer: [16]u8
	received, err := engine_read(conn, buffer[:])
	testing.expect_value(t, err, nil)
	testing.expect_value(t, string(buffer[:received]), "one")
	testing.expect_value(t, len(state.written), 0)

	received, err = engine_read(conn, buffer[:])
	testing.expect_value(t, err, nil)
	testing.expect_value(t, string(buffer[:received]), "two")
	plain: [128]u8
	kind, body, e := engine_record_open(&receiver, plain[:], state.written[:])
	testing.expect_value(t, e, nil)
	testing.expect_value(t, kind, TLS_Content_Type.Handshake)
	testing.expect_value(t, string(body), "\x18\x00\x00\x01\x01")
}

@(test)
async_writes_after_the_peer_closes :: proc(t: ^testing.T) {
	stream := new(TCP_Test_Stream)
	defer free(stream)
	defer tcp_test_destroy(stream)
	c := write_split_conn(stream)
	defer free(c)
	peer_send, peer_receive := write_split_peer()
	tcp_test_record(stream, &peer_send, .Alert, []u8{1, 0})
	write_split_read(t, c, stream, "", net.Connection_Error.Peer_Closed)

	written: TCP_Test_Result
	writing := tcp_test_op(&written)
	testing.expect_value(t, net.async_write(async_connection(c), &writing, transmute([]u8)string("ok")), nil)
	tcp_test_run(stream)
	testing.expect_value(t, written.calls, 1)
	testing.expect_value(t, written.error, nil)
	testing.expect_value(t, written.count, 2)
	write_split_close(t, c, stream)
	plain: [64]u8
	kinds := [2]TLS_Content_Type{.Application_Data, .Alert}
	bodies := [2]string{"ok", "\x01\x00"}
	at := 0
	for i in 0 ..< 2 {
		if !testing.expectf(t, len(stream.output) > at + RECORD_HEADER_SIZE, "record %d missing", i) {
			return
		}
		n := RECORD_HEADER_SIZE + (int(stream.output[at + 3]) << 8 | int(stream.output[at + 4]))
		kind, body, e := engine_record_open(&peer_receive, plain[:], stream.output[at:at + n])
		testing.expect_value(t, e, nil)
		testing.expect_value(t, kind, kinds[i])
		testing.expect_value(t, string(body), bodies[i])
		at += n
	}
	testing.expect_value(t, len(stream.output), at)
}

@(test)
async_client_alerts_the_server_before_failing :: proc(t: ^testing.T) {
	cases := [?]struct {
		name:  string,
		feed:  proc(stream: ^TCP_Test_Stream, peer: ^Record_Protection),
		alert: int,
	} {
		{"a record that does not open", proc(stream: ^TCP_Test_Stream, peer: ^Record_Protection) {
			tcp_test_record(stream, peer, .Application_Data, transmute([]u8)string("tampered"))
			stream.input[len(stream.input) - 1] ~= 1
		}, int(Alert_Description.Bad_Record_Mac)},
		{"an outer handshake record", proc(stream: ^TCP_Test_Stream, _: ^Record_Protection) {
			append(&stream.input, 22, 3, 3, 0, 1, 0)
			tcp_test_wake(stream)
		}, int(Alert_Description.Unexpected_Message)},
		{"a malformed KeyUpdate", proc(stream: ^TCP_Test_Stream, peer: ^Record_Protection) {
			tcp_test_record(stream, peer, .Handshake, []u8{24, 0, 0, 1, 7})
		}, int(Alert_Description.Illegal_Parameter)},
		{"the server's own alert", proc(stream: ^TCP_Test_Stream, peer: ^Record_Protection) {
			tcp_test_record(stream, peer, .Alert, []u8{2, 40})
		}, -1},
	}
	for c in cases {
		stream := new(TCP_Test_Stream)
		conn := write_split_conn(stream)
		peer_send, peer_receive := write_split_peer()

		read: TCP_Test_Result
		reading := tcp_test_op(&read)
		storage: [64]u8
		testing.expect_value(t, net.async_read(async_connection(conn), &reading, storage[:]), nil)
		tcp_test_run(stream)
		c.feed(stream, &peer_send)
		tcp_test_run(stream)
		testing.expectf(t, read.calls == 1 && read.error == net.Connection_Error.Protocol_Failed, "%s: %v", c.name, read)
		testing.expectf(t, stream.close_calls == 1, "%s: closed %d times", c.name, stream.close_calls)
		if c.alert < 0 {
			testing.expectf(t, len(stream.output) == 0, "%s: %d bytes sent", c.name, len(stream.output))
		} else {
			plain: [MAX_CIPHERTEXT_SIZE]u8
			kind, content, open_error := engine_record_open(&peer_receive, plain[:], stream.output[:])
			testing.expectf(t, open_error == nil && kind == .Alert, "%s: %v %v", c.name, open_error, kind)
			testing.expectf(t, len(content) == 2 && content[0] == 2 && int(content[1]) == c.alert, "%s: alert %v", c.name, content)
		}

		closed: TCP_Test_Result
		closing := tcp_test_op(&closed)
		_ = net.async_close(async_connection(conn), &closing)
		tcp_test_run(stream)
		free(conn)
		tcp_test_destroy(stream)
		free(stream)
	}
}

@(test)
engine_config_validate_reports_missing_server_name :: proc(t: ^testing.T) {
	roots := make([]^x509.Certificate, 0)
	config := Config{root_cas = roots, no_system_roots = true}
	testing.expect_value(t, engine_config_validate(config), Client_Error.Missing_Server_Name)
}

@(test)
engine_config_validate_reports_invalid_timeout :: proc(t: ^testing.T) {
	config := Config{server_name = "localhost", no_system_roots = true, handshake_timeout = -time.Second}
	testing.expect_value(t, engine_config_validate(config), Client_Error.Invalid_Timeout)
}

@(test)
engine_config_validate_reports_invalid_trust_root :: proc(t: ^testing.T) {
	roots := []^x509.Certificate{nil}
	config := Config{server_name = "localhost", root_cas = roots}
	testing.expect_value(t, engine_config_validate(config), Client_Error.Invalid_Trust_Root)
}

@(test)
engine_config_validate_reports_invalid_offer :: proc(t: ^testing.T) {
	suites := [1]Cipher_Suite{.TLS_AES_128_GCM_SHA256}
	config := Config{server_name = "localhost", no_system_roots = true, offer = .Upstream, _cipher_suites = suites[:1]}
	testing.expect_value(t, engine_config_validate(config), Client_Error.None)
	unknown := [1]Cipher_Suite{Cipher_Suite(0xffff)}
	config._cipher_suites = unknown[:1]
	testing.expect_value(t, engine_config_validate(config), Client_Error.Invalid_Offer)
	config.offer = .Compatible
	config._cipher_suites = suites[:1]
	testing.expect_value(t, engine_config_validate(config), Client_Error.Invalid_Offer)
}

@(test)
engine_client_reports_nil_connection_and_invalid_transport :: proc(t: ^testing.T) {
	config := Config{server_name = "localhost", no_system_roots = true}
	testing.expect_value(t, engine_client(nil, {}, config), Client_Error.Nil_Connection)
	conn := new(Conn)
	defer free(conn)
	testing.expect_value(t, engine_client(conn, {}, config), Client_Error.Invalid_Transport)
}

@(test)
engine_async_client_reports_nil_connection_and_invalid_transport :: proc(t: ^testing.T) {
	config := Config{server_name = "localhost", no_system_roots = true}
	testing.expect_value(t, engine_async_client(nil, {}, {}, config), Client_Error.Nil_Connection)
	conn := new(Async_Conn)
	defer free(conn)
	testing.expect_value(t, engine_async_client(conn, {}, {}, config), Client_Error.Invalid_Transport)
}

@(test)
application_record_write_reports_seal_failed_at_the_key_usage_bound :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	record_protection_init(&conn.application.send, [16]u8{1 = 9}, [12]u8{5 = 4})
	conn.application.send.seq = record_protection_limit(&conn.application.send)
	_, at_bound := application_record_write(conn, .Application_Data, []u8{1})
	testing.expect_value(t, at_bound, Error(Record_Error.Seal_Failed))
}

Key_Update_Test_Transport :: struct {
	input:       []u8,
	at:          int,
	output:      [dynamic]u8,
	writes:      int,
	write_error: net.Network_Error,
}

key_update_test_read :: proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {
	s := cast(^Key_Update_Test_Transport)data
	if s.at == len(s.input) {
		return 0, net.Connection_Error.Peer_Closed
	}
	n := copy(dst, s.input[s.at:])
	s.at += n
	return n, nil
}

key_update_test_write :: proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
	s := cast(^Key_Update_Test_Transport)data
	s.writes += 1
	if s.write_error != nil {
		return 0, s.write_error
	}
	append(&s.output, ..src)
	return len(src), nil
}

key_update_test_close :: proc(data: rawptr) -> net.Network_Error {
	return nil
}

Key_Update_Test_Peer :: struct {
	secrets: Connection_Secrets,
	send:    Record_Protection,
	receive: Record_Protection,
	input:   [dynamic]u8,
}

key_update_test_peer_init :: proc(peer: ^Key_Update_Test_Peer) {
	internal_test_secrets(&peer.secrets, true)
	record_protection_init(&peer.send, &peer.secrets.server_aead)
	record_protection_init(&peer.receive, &peer.secrets.client_aead)
}

key_update_test_peer_destroy :: proc(peer: ^Key_Update_Test_Peer) {
	clear_connection_secrets(&peer.secrets)
	delete(peer.input)
}

key_update_test_peer_data :: proc(peer: ^Key_Update_Test_Peer, data: string) {
	wire: [RECORD_HEADER_SIZE + 64]u8
	n, e := engine_record_seal(&peer.send, wire[:], .Application_Data, transmute([]u8)data)
	assert(e == nil)
	append(&peer.input, ..wire[:n])
}

key_update_test_peer_request :: proc(peer: ^Key_Update_Test_Peer) {
	wire: [RECORD_HEADER_SIZE + 64]u8
	request := [?]u8{ u8(Handshake_Type.Key_Update), 0, 0, 1, u8(Key_Update_Request.Update_Requested) }
	n, e := engine_record_seal(&peer.send, wire[:], .Handshake, request[:])
	assert(e == nil)
	append(&peer.input, ..wire[:n])
	update_connection_secret(&peer.secrets, false)
	record_protection_init(&peer.send, &peer.secrets.server_aead)
}

key_update_test_peer_rotate_receive :: proc(peer: ^Key_Update_Test_Peer) {
	update_connection_secret(&peer.secrets, true)
	record_protection_init(&peer.receive, &peer.secrets.client_aead)
}

key_update_test_peer_open :: proc(
	t: ^testing.T,
	peer: ^Key_Update_Test_Peer,
	output: []u8,
	at: ^int,
	plain: []u8,
	loc := #caller_location,
) -> (
	TLS_Content_Type,
	[]u8,
) {
	if !testing.expect(t, len(output) - at^ >= RECORD_HEADER_SIZE, "no record left", loc = loc) {
		return {}, nil
	}
	size := RECORD_HEADER_SIZE + int(output[at^ + 3]) << 8 + int(output[at^ + 4])
	if !testing.expect(t, len(output) - at^ >= size, "a torn record", loc = loc) {
		return {}, nil
	}
	kind, body, e := engine_record_open(&peer.receive, plain, output[at^:][:size])
	testing.expect_value(t, e, nil, loc)
	at^ += size
	return kind, body
}

key_update_test_conn :: proc(conn: ^Conn, transport: ^Key_Update_Test_Transport) {
	secrets: Connection_Secrets
	defer clear_connection_secrets(&secrets)
	internal_test_secrets(&secrets, true)
	application_init(&conn.application, &secrets)
	conn.phase = .Established
	conn.transport = {
		data  = transport,
		read  = key_update_test_read,
		write = key_update_test_write,
		close = key_update_test_close,
	}
}

key_update_test_read_expect :: proc(
	t: ^testing.T,
	conn: ^Conn,
	expected: string,
	loc := #caller_location,
) {
	storage: [8]u8
	received, err := engine_read(conn, storage[:])
	testing.expect_value(t, err, nil, loc)
	testing.expect_value(t, string(storage[:received]), expected, loc)
}

@(test)
blocking_read_of_a_key_update_request_writes_nothing_and_the_next_write_answers_first :: proc(
	t: ^testing.T,
) {
	peer: Key_Update_Test_Peer
	key_update_test_peer_init(&peer)
	defer key_update_test_peer_destroy(&peer)
	key_update_test_peer_data(&peer, "a")
	key_update_test_peer_request(&peer)
	key_update_test_peer_data(&peer, "b")
	key_update_test_peer_request(&peer)
	key_update_test_peer_request(&peer)
	key_update_test_peer_data(&peer, "c")

	transport := Key_Update_Test_Transport {
		input = peer.input[:],
	}
	defer delete(transport.output)
	conn := new(Conn)
	defer free(conn)
	defer application_clear(&conn.application)
	key_update_test_conn(conn, &transport)

	key_update_test_read_expect(t, conn, "a")
	testing.expect(t, !conn.application.key_update_pending)
	key_update_test_read_expect(t, conn, "b")
	testing.expect(t, conn.application.key_update_pending)
	key_update_test_read_expect(t, conn, "c")
	testing.expect(t, conn.application.key_update_pending)
	testing.expect_value(t, transport.writes, 0)
	testing.expect_value(t, len(transport.output), 0)
	testing.expect_value(t, conn.application.send.gen, peer.receive.gen)

	written, write_error := engine_write(conn, transmute([]u8)string("hi"))
	testing.expect_value(t, write_error, nil)
	testing.expect_value(t, written, 2)
	testing.expect(t, !conn.application.key_update_pending)
	testing.expect_value(t, transport.writes, 2)

	plain: [128]u8
	at := 0
	kind, body := key_update_test_peer_open(t, &peer, transport.output[:], &at, plain[:])
	testing.expect_value(t, kind, TLS_Content_Type.Handshake)
	answer := [?]u8{ u8(Handshake_Type.Key_Update), 0, 0, 1, 0 }
	testing.expect(t, string(body) == string(answer[:]), "the answer asks for nothing back")

	key_update_test_peer_rotate_receive(&peer)
	kind, body = key_update_test_peer_open(t, &peer, transport.output[:], &at, plain[:])
	testing.expect_value(t, kind, TLS_Content_Type.Application_Data)
	testing.expect_value(t, string(body), "hi")
	testing.expect_value(t, at, len(transport.output))

	written, write_error = engine_write(conn, transmute([]u8)string("again"))
	testing.expect_value(t, write_error, nil)
	testing.expect_value(t, written, 5)
	testing.expect_value(t, transport.writes, 3)
	kind, body = key_update_test_peer_open(t, &peer, transport.output[:], &at, plain[:])
	testing.expect_value(t, kind, TLS_Content_Type.Application_Data)
	testing.expect_value(t, string(body), "again")
	testing.expect_value(t, at, len(transport.output))
}

@(test)
blocking_write_that_cannot_send_the_owed_key_update_fails_the_connection :: proc(t: ^testing.T) {
	peer: Key_Update_Test_Peer
	key_update_test_peer_init(&peer)
	defer key_update_test_peer_destroy(&peer)
	key_update_test_peer_request(&peer)
	key_update_test_peer_data(&peer, "a")

	transport := Key_Update_Test_Transport {
		input       = peer.input[:],
		write_error = net.TCP_Send_Error.Timeout,
	}
	defer delete(transport.output)
	conn := new(Conn)
	defer free(conn)
	defer application_clear(&conn.application)
	key_update_test_conn(conn, &transport)

	key_update_test_read_expect(t, conn, "a")
	testing.expect_value(t, transport.writes, 0)

	written, write_error := engine_write(conn, transmute([]u8)string("hi"))
	testing.expect_value(t, write_error, Error(net.Network_Error(net.TCP_Send_Error.Timeout)))
	testing.expect_value(t, written, 0)
	testing.expect_value(t, transport.writes, 1)
	testing.expect_value(t, conn.phase, Conn_Phase.Failed)

	_, read_error := engine_read(conn, transmute([]u8)string("x"))
	testing.expect_value(t, read_error, Error(net.Network_Error(net.TCP_Send_Error.Timeout)))
}
