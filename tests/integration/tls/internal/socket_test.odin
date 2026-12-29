package tls

import "base:runtime"
import "core:crypto/x509"
import "core:io"
import "core:mem"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"

Socket_Test_Script :: enum {
	Echo,
	Echo_After_Key_Update_Request,
	Close,
	Sink,
	Echo_Then_Reset,
}

Socket_Test_Server :: struct {
	listener:     net.TCP_Socket,
	endpoint:     net.Endpoint,
	worker:       ^thread.Thread,
	script:       Socket_Test_Script,
	alpn:         []string,
	established:  bool,
	server_name:  [64]u8,
	name_size:    int,
	suite:        Cipher_Suite,
	clean_close:  bool,
	key_updates:  int,
	echoed:       int,
	peer_alert:   u8,
	echo_live_bytes: int,
}

Socket_Test_Peer :: struct {
	stream: TCP_Test_Stream,
	fd:     net.TCP_Socket,
	sent:   int,
	eof:    bool,
}

socket_test_pump :: proc(peer: ^Socket_Test_Peer, calls: ^int) {
	buffer: [16 * 1024]u8
	for {
		tcp_test_run(&peer.stream)

		for peer.sent < len(peer.stream.output) {
			n, err := net.send_tcp(peer.fd, peer.stream.output[peer.sent:])
			if err != nil {
				peer.eof = true
				break
			}
			peer.sent += n
		}

		if calls^ > 0 || peer.eof {
			return
		}

		n, err := net.recv_tcp(peer.fd, buffer[:])
		if err != nil || n == 0 {
			peer.eof = true
			peer.stream.read_error = net.Connection_Error.Peer_Closed
		} else {
			append(&peer.stream.input, ..buffer[:n])
		}
		tcp_test_wake(&peer.stream)
		tcp_test_run(&peer.stream)
		if peer.eof {
			return
		}
	}
}

socket_test_serve :: proc(server: ^Socket_Test_Server) {
	fd, _, accept_error := net.accept_tcp(server.listener)
	if accept_error != nil {
		return
	}
	defer net.close(fd)

	store := matrix_server_store(nil, false)
	defer certificate_destroy(store)

	peer := new(Socket_Test_Peer)
	defer free(peer)
	defer tcp_test_destroy(&peer.stream)
	peer.fd = fd

	engine := new(Server_Async_Conn)
	defer free(engine)

	config := Server_Async_Config{certificates = {store}, current_time = time.now()}
	config.handshake = SERVER_HANDSHAKE_DEFAULT_CONFIG
	config.handshake.offer = .Upstream
	config.parameters.next_protos = server.alpn
	transport := net.Async_Connection{data = &peer.stream, submit = tcp_test_submit, cancel = tcp_test_cancel}
	executor := net.Async_Executor{data = &peer.stream, schedule = tcp_test_schedule}
	if engine_server_async_server(engine, transport, executor, config, context.allocator) != .None {
		return
	}

	accepted: TCP_Test_Result
	accept := Server_Async_Handshake_Operation{callback = tcp_test_handshake, user_data = &accepted}
	engine_server_async_handshake(engine, &accept)
	socket_test_pump(peer, &accepted.calls)

	if accepted.calls == 1 && accepted.error == nil {
		state := server_async_connection_state(engine)
		server.established = true
		server.suite = state.cipher_suite
		server.name_size = copy(server.server_name[:], state.server_name)
		socket_test_script(server, engine, peer)
		if server.script == .Echo_Then_Reset {
			_ = net.set_option(fd, .Linger, time.Duration(0))
			engine_server_async_abandon(engine)
			return
		}
	}

	server.key_updates = server_async_stats(engine).received_key_updates
	server.clean_close = engine._peer_closed
	if alert, alerted := engine_server_async_failure(engine).(Protocol_Error); alerted {
		server.peer_alert = u8(PROTOCOL_ERROR_TO_ALERT[alert])
	}

	closed: TCP_Test_Result
	closing := tcp_test_op(&closed)
	net.async_close(server_async_connection(engine), &closing)
	peer.eof = false
	socket_test_pump(peer, &closed.calls)
}

socket_test_script :: proc(server: ^Socket_Test_Server, engine: ^Server_Async_Conn, peer: ^Socket_Test_Peer) {
	stream := server_async_connection(engine)
	if server.script == .Close {
		return
	}

	if server.script == .Echo_After_Key_Update_Request {
		engine_server_async_key_update(engine, true)
	}

	storage := make([]u8, 16 * 1024)
	defer delete(storage)
	for {
		received: TCP_Test_Result
		reading := tcp_test_op(&received)
		if net.async_read(stream, &reading, storage) != nil {
			return
		}

		socket_test_pump(peer, &received.calls)
		if received.calls == 0 || received.error != nil || received.count == 0 {
			return
		}

		if server.script == .Sink {
			continue
		}

		sent: TCP_Test_Result
		sending := tcp_test_op(&sent)
		if net.async_write(stream, &sending, storage[:received.count]) != nil {
			return
		}

		socket_test_pump(peer, &sent.calls)
		if sent.calls == 0 || sent.error != nil {
			return
		}
		server.echoed += received.count
		if server.echo_live_bytes < 0 {
			server.echo_live_bytes = server_async_stats(engine).live_bytes
		}
		if server.script == .Echo_Then_Reset {
			return
		}
	}
}

socket_test_start :: proc(t: ^testing.T, server: ^Socket_Test_Server, script: Socket_Test_Script, alpn: []string = nil) -> bool {
	server.script = script
	server.alpn = alpn
	server.echo_live_bytes = -1

	listener, listen_error := net.listen_tcp({address = net.IP4_Loopback, port = 0})
	if !testing.expect(t, listen_error == nil) {
		return false
	}

	endpoint, endpoint_error := net.bound_endpoint(listener)
	testing.expect(t, endpoint_error == nil)
	server.listener = listener
	server.endpoint = endpoint
	server.worker = thread.create_and_start_with_poly_data(server, socket_test_serve, runtime.default_context())
	return true
}

socket_test_join :: proc(server: ^Socket_Test_Server) {
	thread.join(server.worker)
	thread.destroy(server.worker)
	net.close(server.listener)
}

socket_test_dial :: proc(t: ^testing.T, server: ^Socket_Test_Server) -> net.TCP_Socket {
	fd, dial_error := net.dial_tcp_from_endpoint(server.endpoint)
	testing.expect(t, dial_error == nil)
	return fd
}

socket_test_echo :: proc(t: ^testing.T, socket: ^Socket, request: string, loc := #caller_location) {
	sent, send_error := send(socket, transmute([]u8)request)
	testing.expect_value(t, send_error, nil, loc)
	testing.expect_value(t, sent, len(request), loc)

	answer: [256]u8
	used := 0
	for used < len(request) {
		n, recv_error := recv(socket, answer[used:len(request)])
		if !testing.expect_value(t, recv_error, nil, loc) {
			return
		}
		used += n
	}
	testing.expect_value(t, string(answer[:used]), request, loc)
}

@(test)
socket_handshake_transfers_and_closes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)

	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Echo, {"http/1.1"}) {
		return
	}

	socket: Socket
	offered := [?]Alpn_Protocols{.Http_2, .Http_1_1}
	established := client_handshake(&socket, socket_test_dial(t, &server), "localhost", roots.roots[:roots.count], offered[:])
	testing.expect_value(t, established, nil)
	testing.expect_value(t, socket_error(&socket), nil)
	testing.expect_value(t, socket.alpn_protocol, Alpn_Protocols.Http_1_1)

	expected := config_cipher_suites(&Config{offer = .Upstream})[0]
	testing.expect_value(t, socket.cipher_suite, expected)

	empty, empty_error := send(&socket, nil)
	testing.expect_value(t, empty, 0)
	testing.expect_value(t, empty_error, nil)

	socket_test_echo(t, &socket, "over the facade")

	request := "partial reads"
	_, send_error := send(&socket, transmute([]u8)request)
	testing.expect_value(t, send_error, nil)
	head: [4]u8
	tail: [32]u8
	head_size, head_error := recv(&socket, head[:])
	tail_size, tail_error := recv(&socket, tail[:])
	testing.expect_value(t, head_error, nil)
	testing.expect_value(t, tail_error, nil)
	testing.expect_value(t, string(head[:head_size]), "part")
	testing.expect_value(t, string(tail[:tail_size]), "ial reads")

	close(&socket)
	testing.expect_value(t, socket_error(&socket), Error(io.Error.Closed))
	testing.expect_value(t, socket.fd, net.TCP_Socket{})
	testing.expect(t, socket._state.conn == nil)

	close(&socket)
	_, after_close := send(&socket, transmute([]u8)request)
	testing.expect_value(t, after_close, Error(io.Error.Closed))
	_, recv_after_close := recv(&socket, tail[:])
	testing.expect_value(t, recv_after_close, Error(io.Error.Closed))

	socket_test_join(&server)
	testing.expect(t, server.established)
	testing.expect_value(t, server.suite, expected)
	testing.expect_value(t, string(server.server_name[:server.name_size]), "localhost")
	testing.expect(t, server.clean_close)
	testing.expect_value(t, server.echoed, len("over the facade") + len(request))
}

@(test)
socket_recv_reports_the_peers_close_notify :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)

	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Close) {
		return
	}

	socket: Socket
	established := client_handshake(&socket, socket_test_dial(t, &server), "localhost", roots.roots[:roots.count])
	testing.expect_value(t, established, nil)
	testing.expect_value(t, socket.alpn_protocol, Alpn_Protocols.None)

	storage: [16]u8
	for _ in 0 ..< 2 {
		n, err := recv(&socket, storage[:])
		testing.expect_value(t, n, 0)
		testing.expect_value(t, err, Error(Protocol_Error.Close_Notify))
	}

	testing.expect_value(t, socket_error(&socket), nil)
	_, stream_error := io.read(to_stream(&socket), storage[:])
	testing.expect_value(t, stream_error, io.Error.EOF)

	close(&socket)
	socket_test_join(&server)
}

@(test)
socket_verifies_the_chain_against_the_trust_roots :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)

	strangers: Cert_Pool
	matrix_roots(&strangers, true)
	defer cert_pool_destroy(&strangers)

	Case :: struct {
		host:     string,
		roots:    []^x509.Certificate,
		expected: Error,
		alert:    Alert_Description,
	}
	cases := [?]Case {
		{"localhost", strangers.roots[:strangers.count], Protocol_Error.Unknown_Ca, .Unknown_Ca},
		{"localhost", nil, Protocol_Error.Unknown_Ca, .Unknown_Ca},
		{"other.example", roots.roots[:roots.count], Protocol_Error.Bad_Certificate, .Bad_Certificate},
		{strings.repeat("a", SNI_MAX_HOSTNAME_SIZE + 1, context.temp_allocator), roots.roots[:roots.count], General_Error.Invalid_SNI_Hostname, .Close_Notify},
	}

	for entry in cases {
		server: Socket_Test_Server
		if !socket_test_start(t, &server, .Close) {
			return
		}

		socket: Socket
		fd := socket_test_dial(t, &server)
		failure := client_handshake(&socket, fd, entry.host, entry.roots)
		testing.expectf(t, failure == entry.expected, "%q: %v", entry.host, failure)
		testing.expect_value(t, socket_error(&socket), entry.expected)
		testing.expect(t, socket._state.conn == nil)

		storage: [8]u8
		_, send_error := send(&socket, storage[:])
		_, recv_error := recv(&socket, storage[:])
		testing.expect_value(t, send_error, Error(io.Error.Closed))
		testing.expect_value(t, recv_error, Error(io.Error.Closed))

		if socket.fd == {} {
			net.close(fd)
		}
		close(&socket)
		testing.expect_value(t, socket.fd, net.TCP_Socket{})
		testing.expect_value(t, socket_error(&socket), entry.expected)

		socket_test_join(&server)
		testing.expect(t, !server.established)
		testing.expectf(t, server.peer_alert == u8(entry.alert), "%q: alert %v", entry.host, server.peer_alert)
	}
}

@(test)
socket_skips_verification_and_omits_sni_for_an_address :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	Case :: struct {
		host, sni: string,
	}
	for entry in ([?]Case{{"127.0.0.1", ""}, {"::1", ""}, {"", ""}, {"unknown.example", "unknown.example"}}) {
		server: Socket_Test_Server
		if !socket_test_start(t, &server, .Echo) {
			return
		}

		socket: Socket
		established := client_handshake(&socket, socket_test_dial(t, &server), entry.host, nil, unsafe_skip_verify = true)
		testing.expectf(t, established == nil, "%q: %v", entry.host, established)
		if established == nil {
			socket_test_echo(t, &socket, "unverified")
		}

		close(&socket)
		socket_test_join(&server)
		testing.expect(t, server.established)
		testing.expect_value(t, string(server.server_name[:server.name_size]), entry.sni)
	}
}

@(test)
socket_stream_reads_writes_and_closes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)

	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Echo) {
		return
	}

	socket: Socket
	established := client_handshake(&socket, socket_test_dial(t, &server), "localhost", roots.roots[:roots.count])
	testing.expect_value(t, established, nil)

	stream := to_stream(&socket)
	request := "through io.Stream"
	written, write_error := io.write_string(stream, request)
	testing.expect_value(t, write_error, nil)
	testing.expect_value(t, written, len(request))

	answer: [32]u8
	received, read_error := io.read_full(stream, answer[:len(request)])
	testing.expect_value(t, read_error, nil)
	testing.expect_value(t, string(answer[:received]), request)
	testing.expect_value(t, io.flush(stream), nil)

	testing.expect_value(t, io.close(stream), nil)
	testing.expect_value(t, socket_error(&socket), Error(io.Error.Closed))
	_, closed_error := io.write_string(stream, request)
	testing.expect_value(t, closed_error, io.Error.Closed)

	socket_test_join(&server)
	testing.expect(t, server.clean_close)
}

Socket_Test_Sender :: struct {
	socket:  ^Socket,
	payload: []u8,
	sent:    int,
	error:   Error,
}

socket_test_send_all :: proc(sender: ^Socket_Test_Sender) {
	sender.sent, sender.error = send(sender.socket, sender.payload)
}

@(test)
socket_sends_and_receives_on_two_threads :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)

	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Echo_After_Key_Update_Request) {
		return
	}

	socket: Socket
	established := client_handshake(&socket, socket_test_dial(t, &server), "localhost", roots.roots[:roots.count])
	testing.expect_value(t, established, nil)

	payload := make([]u8, 4 * 1024 * 1024)
	defer delete(payload)
	for &b, i in payload {
		b = u8(i * 31 >> 3)
	}

	sender := Socket_Test_Sender{socket = &socket, payload = payload}
	worker := thread.create_and_start_with_poly_data(&sender, socket_test_send_all, runtime.default_context())

	echoed := make([]u8, len(payload))
	defer delete(echoed)
	used := 0
	for used < len(echoed) {
		n, err := recv(&socket, echoed[used:])
		if !testing.expect_value(t, err, nil) {
			break
		}
		used += n
	}

	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, sender.error, nil)
	testing.expect_value(t, sender.sent, len(payload))
	testing.expect_value(t, used, len(payload))
	testing.expect(t, string(echoed) == string(payload))

	close(&socket)
	socket_test_join(&server)
	testing.expect_value(t, server.key_updates, 1)
	testing.expect(t, server.clean_close)
}

Socket_Test_Receiver :: struct {
	socket:  ^Socket,
	error:   Error,
	done:    bool,
	entered: bool,
}

socket_test_recv_blocked :: proc(receiver: ^Socket_Test_Receiver) {
	storage: [8]u8
	sync.atomic_store(&receiver.entered, true)
	_, receiver.error = recv(receiver.socket, storage[:])
	sync.atomic_store(&receiver.done, true)
}

RECV_SETTLE :: 50 * time.Millisecond

@(test)
socket_close_wakes_a_blocked_recv :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)

	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Sink) {
		return
	}

	socket: Socket
	established := client_handshake(&socket, socket_test_dial(t, &server), "localhost", roots.roots[:roots.count])
	testing.expect_value(t, established, nil)

	receiver := Socket_Test_Receiver{socket = &socket}
	worker := thread.create_and_start_with_poly_data(&receiver, socket_test_recv_blocked, runtime.default_context())

	for began := time.tick_now(); !sync.atomic_load(&receiver.entered) && time.tick_since(began) < 30 * time.Second; {
		time.sleep(time.Millisecond)
	}
	testing.expect(t, sync.atomic_load(&receiver.entered), "the receiver called recv")
	time.sleep(RECV_SETTLE)
	testing.expect(t, !sync.atomic_load(&receiver.done))
	close(&socket)

	thread.join(worker)
	thread.destroy(worker)
	testing.expect(t, receiver.done)
	testing.expect_value(t, receiver.error, Error(io.Error.Closed))
	testing.expect_value(t, socket_error(&socket), Error(io.Error.Closed))

	socket_test_join(&server)
	testing.expect(t, server.clean_close)
}

@(test)
socket_logs_secrets_to_the_callers_file :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Echo_After_Key_Update_Request) {
		return
	}

	logger, create_error := os.create_temp_file("", "odin-tls-keylog-*.txt")
	if !testing.expect(t, create_error == nil) {
		socket_test_join(&server)
		return
	}
	path := strings.clone(os.name(logger))
	defer delete(path)
	defer os.remove(path)
	defer os.close(logger)

	socket: Socket
	established := client_handshake(&socket, socket_test_dial(t, &server), "localhost", nil, unsafe_skip_verify = true, unsafe_secret_logger = logger)
	testing.expect_value(t, established, nil)
	if established == nil {
		socket_test_echo(t, &socket, "logged")
	}
	close(&socket)
	socket_test_join(&server)

	_, write_error := os.write_string(logger, "# still open\n")
	testing.expect_value(t, write_error, nil)

	second: Socket_Test_Server
	if !socket_test_start(t, &second, .Echo_After_Key_Update_Request) {
		return
	}
	other: Socket
	established = client_handshake(&other, socket_test_dial(t, &second), "localhost", nil, unsafe_skip_verify = true, unsafe_secret_logger = logger)
	testing.expect_value(t, established, nil)
	if established == nil {
		socket_test_echo(t, &other, "logged again")
	}
	close(&other)
	socket_test_join(&second)

	log, read_error := os.read_entire_file(path, context.allocator)
	defer delete(log)
	testing.expect(t, read_error == nil)
	labels := [?]string {
		"CLIENT_HANDSHAKE_TRAFFIC_SECRET ",
		"SERVER_HANDSHAKE_TRAFFIC_SECRET ",
		"CLIENT_TRAFFIC_SECRET_0 ",
		"SERVER_TRAFFIC_SECRET_0 ",
		"CLIENT_TRAFFIC_SECRET_1 ",
		"SERVER_TRAFFIC_SECRET_1 ",
	}
	for label in labels {
		testing.expectf(t, strings.contains(string(log), label), "missing %s", label)
	}
	testing.expect_value(t, strings.count(string(log), "CLIENT_HANDSHAKE_TRAFFIC_SECRET "), 2)
}

@(test)
close_resolves_for_socket_and_conn :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)

	for wait in ([?]time.Duration{0, 10 * time.Millisecond}) {
		server: Socket_Test_Server
		if !socket_test_start(t, &server, .Sink) {
			return
		}

		socket: Socket
		established := client_handshake(&socket, socket_test_dial(t, &server), "localhost", roots.roots[:roots.count])
		testing.expect_value(t, established, nil)
		if wait == 0 {
			close(&socket)
		} else {
			close(&socket, wait)
		}
		testing.expect_value(t, socket_error(&socket), Error(io.Error.Closed))

		socket_test_join(&server)
		testing.expect(t, server.clean_close)
	}

	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Sink) {
		return
	}

	conn := new(Conn)
	defer free(conn)
	config := Config{root_cas = roots.roots[:roots.count], offer = .Upstream}
	dialed := engine_dial(conn, "localhost", server.endpoint.port, config)
	testing.expect_value(t, dialed, nil)
	testing.expect_value(t, close(conn), nil)
	testing.expect_value(t, conn.phase, Conn_Phase.Closed)
	testing.expect_value(t, close(conn), conn_close(conn))

	socket_test_join(&server)
	testing.expect(t, server.clean_close)
}

@(test)
client_allocates_only_from_the_allocator_it_was_given :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)

	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	given := mem.tracking_allocator(&tracker)

	{
		server: Socket_Test_Server
		if !socket_test_start(t, &server, .Echo) {
			return
		}
		fd := socket_test_dial(t, &server)

		socket: Socket
		established, sent, received: Error
		reply: [8]u8
		{
			context.allocator = mem.panic_allocator()
			established = client_handshake(&socket, fd, "localhost", roots.roots[:roots.count], allocator = given)
			if established == nil {
				_, sent = send(&socket, transmute([]u8)string("ping"))
				_, received = recv(&socket, reply[:])
			}
			close(&socket)
		}
		socket_test_join(&server)
		testing.expect_value(t, established, nil)
		testing.expect_value(t, sent, nil)
		testing.expect_value(t, received, nil)
	}
	testing.expect(t, tracker.total_allocation_count > 0)
	testing.expect_value(t, tracker.current_memory_allocated, 0)
	testing.expect_value(t, len(tracker.bad_free_array), 0)

	{
		server: Socket_Test_Server
		if !socket_test_start(t, &server, .Echo) {
			return
		}
		tcp := net.TCP_Connection {
			socket = socket_test_dial(t, &server),
		}

		conn := new(Conn)
		defer free(conn)
		before := tracker.total_allocation_count
		wrapped, established, received, closed: Error
		reply: [8]u8
		{
			context.allocator = mem.panic_allocator()
			wrapped = client(conn, net.tcp_connection(&tcp), {server_name = "localhost", root_cas = roots.roots[:roots.count]}, given)
			if wrapped == nil {
				established = handshake(conn)
			}
			if wrapped == nil && established == nil {
				_, received = write(conn, transmute([]u8)string("ping"))
				if received == nil {
					_, received = read(conn, reply[:])
				}
			}
			closed = conn_close(conn)
		}
		socket_test_join(&server)
		testing.expect_value(t, wrapped, nil)
		testing.expect_value(t, established, nil)
		testing.expect_value(t, received, nil)
		testing.expect_value(t, closed, nil)
		testing.expect(t, tracker.total_allocation_count > before)
	}
	testing.expect_value(t, tracker.current_memory_allocated, 0)
	testing.expect_value(t, len(tracker.bad_free_array), 0)
}

@(test)
dials_open_close_on_exec_sockets :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)
	config := Config{root_cas = roots.roots[:roots.count], offer = .Upstream}

	for until in ([?]bool{false, true}) {
		server: Socket_Test_Server
		if !socket_test_start(t, &server, .Sink) {
			return
		}
		conn := new(Conn)
		defer free(conn)
		if until {
			dialed := dial_until(conn, "localhost", server.endpoint.port, config, time.time_add(time.now(), 10 * time.Second), nil, nil)
			testing.expect_value(t, dialed, nil)
		} else {
			dialed := engine_dial(conn, "localhost", server.endpoint.port, config)
			testing.expect_value(t, dialed, nil)
		}
		flags := posix.fcntl(posix.FD(conn.tcp.socket), .GETFD)
		testing.expectf(t, flags >= 0 && flags & posix.FD_CLOEXEC != 0, "dial_until %v: FD_CLOEXEC clear (%d)", until, flags)
		testing.expect_value(t, close(conn), nil)
		socket_test_join(&server)
	}
}

@(test)
socket_close_twice_closes_one_descriptor :: proc(t: ^testing.T) {
	fds: [2]posix.FD
	if !testing.expect(t, posix.pipe(&fds) == .OK) {
		return
	}
	saved := posix.dup(0)
	assert(posix.dup2(fds[0], 0) == 0)
	defer {
		if saved >= 0 {
			posix.dup2(saved, 0)
			posix.close(saved)
		} else {
			posix.close(0)
		}
		posix.close(fds[0])
		posix.close(fds[1])
	}

	created, create_error := net.create_socket(.IP4, .TCP)
	if !testing.expect_value(t, create_error, nil) {
		return
	}
	socket: Socket
	socket.fd = created.(net.TCP_Socket)
	socket_set_error(&socket, Protocol_Error.Handshake_Failure)
	close(&socket)
	close(&socket)
	testing.expect_value(t, socket_error(&socket), Error(Protocol_Error.Handshake_Failure))
	testing.expect(t, posix.fcntl(0, .GETFD) != -1)
}

Socket_Test_Silent_Peer :: struct {
	listener: net.TCP_Socket,
	client:   net.TCP_Socket,
	accepted: net.TCP_Socket,
}

socket_test_silent_peer :: proc(t: ^testing.T, peer: ^Socket_Test_Silent_Peer) -> bool {
	listener, listen_error := net.listen_tcp({address = net.IP4_Loopback, port = 0})
	if !testing.expect_value(t, listen_error, nil) {
		return false
	}
	peer.listener = listener

	endpoint, endpoint_error := net.bound_endpoint(listener)
	testing.expect_value(t, endpoint_error, nil)

	client, dial_error := net.dial_tcp_from_endpoint(endpoint)
	if !testing.expect_value(t, dial_error, nil) {
		net.close(listener)
		return false
	}
	peer.client = client

	accepted, _, accept_error := net.accept_tcp(listener)
	if !testing.expect_value(t, accept_error, nil) {
		net.close(client)
		net.close(listener)
		return false
	}
	peer.accepted = accepted
	return true
}

socket_test_silent_peer_close :: proc(peer: ^Socket_Test_Silent_Peer) {
	net.close(peer.accepted)
	net.close(peer.listener)
}

SOCKET_TEST_HANDSHAKE_BOUND ::
	3 * time.Second when .Address in ODIN_SANITIZER_FLAGS else 200 * time.Millisecond

@(test)
socket_handshake_with_a_silent_server_times_out :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	peer: Socket_Test_Silent_Peer
	if !socket_test_silent_peer(t, &peer) {
		return
	}
	defer socket_test_silent_peer_close(&peer)

	timeout := SOCKET_TEST_HANDSHAKE_BOUND
	started := time.tick_now()

	socket: Socket
	failure := client_handshake(
		&socket,
		peer.client,
		"localhost",
		nil,
		unsafe_skip_verify = true,
		handshake_timeout = timeout,
	)
	waited := time.tick_since(started)

	testing.expect_value(t, failure, Error(net.TCP_Recv_Error.Timeout))
	testing.expect_value(t, socket_error(&socket), Error(net.TCP_Recv_Error.Timeout))
	testing.expect(t, waited >= timeout, "the handshake gave up before its deadline")
	testing.expect(t, socket._state.conn == nil)
	testing.expect_value(t, socket._state.read_deadline, time.Time{})
	testing.expect_value(t, socket._state.write_deadline, time.Time{})
	testing.expect_value(t, socket_timeout_read(peer.client, .RCVTIMEO), time.Duration(0))
	testing.expect_value(t, socket_timeout_read(peer.client, .SNDTIMEO), time.Duration(0))

	hello: [5]u8
	n, recv_error := net.recv_tcp(peer.accepted, hello[:])
	testing.expect_value(t, recv_error, nil)
	testing.expect_value(t, n, len(hello))
	testing.expect_value(t, hello[0], u8(22))

	close(&socket)
}

@(test)
socket_handshake_with_a_stalled_server_flight_times_out :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	peer: Socket_Test_Silent_Peer
	if !socket_test_silent_peer(t, &peer) {
		return
	}
	defer socket_test_silent_peer_close(&peer)

	partial_header := [3]u8{ 22, 3, 3 }
	sent, send_error := net.send_tcp(peer.accepted, partial_header[:])
	testing.expect_value(t, send_error, nil)
	testing.expect_value(t, sent, len(partial_header))

	socket: Socket
	failure := client_handshake(
		&socket,
		peer.client,
		"localhost",
		nil,
		unsafe_skip_verify = true,
		handshake_timeout = SOCKET_TEST_HANDSHAKE_BOUND,
	)

	testing.expect_value(t, failure, Error(net.TCP_Recv_Error.Timeout))
	close(&socket)
}

@(test)
socket_handshake_keeps_the_callers_shorter_receive_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	peer: Socket_Test_Silent_Peer
	if !socket_test_silent_peer(t, &peer) {
		return
	}
	defer socket_test_silent_peer_close(&peer)

	caller_timeout := 100 * time.Millisecond
	testing.expect(t, net.set_option(peer.client, .Receive_Timeout, caller_timeout) == .None)

	socket: Socket
	failure := client_handshake(&socket, peer.client, "localhost", nil, unsafe_skip_verify = true)

	testing.expect_value(t, failure, Error(net.TCP_Recv_Error.Would_Block))
	testing.expect_value(t, socket_timeout_read(peer.client, .RCVTIMEO), caller_timeout)
	close(&socket)
}

@(test)
socket_handshake_restores_the_callers_socket_timeouts :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)

	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Echo) {
		return
	}

	receive_timeout := 15 * time.Second
	send_timeout := 12 * time.Second
	fd := socket_test_dial(t, &server)
	testing.expect(t, net.set_option(fd, .Receive_Timeout, receive_timeout) == .None)
	testing.expect(t, net.set_option(fd, .Send_Timeout, send_timeout) == .None)

	socket: Socket
	established := client_handshake(&socket, fd, "localhost", roots.roots[:roots.count])
	testing.expect_value(t, established, nil)
	testing.expect_value(t, socket._state.read_deadline, time.Time{})
	testing.expect_value(t, socket._state.write_deadline, time.Time{})
	testing.expect_value(t, socket_timeout_read(fd, .RCVTIMEO), receive_timeout)
	testing.expect_value(t, socket_timeout_read(fd, .SNDTIMEO), send_timeout)

	socket_test_echo(t, &socket, "after the handshake")
	close(&socket)
	socket_test_join(&server)
}

@(test)
socket_handshake_leaves_a_socket_without_timeouts_blocking :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)

	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Echo) {
		return
	}

	fd := socket_test_dial(t, &server)
	socket: Socket
	established := client_handshake(&socket, fd, "localhost", roots.roots[:roots.count])
	testing.expect_value(t, established, nil)
	testing.expect_value(t, socket_timeout_read(fd, .RCVTIMEO), time.Duration(0))
	testing.expect_value(t, socket_timeout_read(fd, .SNDTIMEO), time.Duration(0))

	socket_test_echo(t, &socket, "after the handshake")
	close(&socket)
	socket_test_join(&server)
}
