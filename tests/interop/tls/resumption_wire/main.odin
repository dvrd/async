package main
import "shared:async/tls"
import "core:fmt"
import "core:net"
import "core:nbio"
import "core:os"
import "core:strings"
import "core:time"

load_store :: proc(dir, name: string) -> ^tls.Credential_Store {
	cert, e := os.read_entire_file(fmt.tprintf("%s/%s.pem", dir, name), context.allocator)
	assert(e == nil)
	defer delete(cert)
	key, ke := os.read_entire_file(fmt.tprintf("%s/%s-key.pem", dir, name), context.allocator)
	assert(ke == nil)
	defer delete(key)
	credential, ce := tls.credential_create(cert, key, {}, context.allocator)
	assert(ce == .None)
	owner, se := tls.credential_store_create({}, context.allocator)
	assert(se.kind == .None)
	assert(tls.credential_store_replace(owner, &credential).kind == .None)
	return owner
}

// One served connection: the TLS handshake, one HTTP/1.1 request read up to
// the end of its head, the "OK" answer and the close.
Session :: struct {
	server:    tls.Server_Async_Conn,
	tcp:       nbio.TCP_Async_Connection,
	handshake: tls.Server_Async_Handshake_Operation,
	read, write, close: net.Async_Operation,
	request:   [4096]u8,
	used:      int,
	state:     ^State,
	closed:    bool,
}

State :: struct {
	count, full, resumed: i32,
	keys:                 ^tls.Server_Ticket_Keys,
	mode:                 string,
	identity:             bool,
	expected:             [32]u8,
	store:                ^tls.Credential_Store,
	dir:                  string,
	ticket:               ^tls.Server_Ticket_Config,
}

RESPONSE :: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"

session_closed :: proc(op: ^net.Async_Operation) {
	s := cast(^Session)op.user_data
	assert(op.result.err == nil)
	s.closed = true
}

session_written :: proc(op: ^net.Async_Operation) {
	s := cast(^Session)op.user_data
	assert(op.result.err == nil && op.result.count == len(RESPONSE))
	s.close = {
		callback  = session_closed,
		user_data = s,
	}
	assert(net.async_close(tls.server_async_connection(&s.server), &s.close) == nil)
}

// The request's effect on the server, applied after the first request as the
// client's second connection must observe it: a ticket key rotation (the
// ticket still resumes), a credential replacement or a policy epoch change
// (the ticket no longer resumes).
apply :: proc(s: ^State) {
	if s.mode == "rotate" {
		assert(tls.server_ticket_keys_rotate(s.keys, time.now()) == nil)
	}
	if s.mode == "credential" {
		replacement := load_store(s.dir, "server")
		lease, e := tls.credential_store_acquire(replacement)
		assert(e.kind == .None)
		_ = tls.credential_store_release(replacement, &lease)
		tls.credential_store_destroy(&replacement)
		cert, ce := os.read_entire_file(fmt.tprintf("%s/server.pem", s.dir), context.allocator)
		assert(ce == nil)
		defer delete(cert)
		key, ke := os.read_entire_file(fmt.tprintf("%s/server-key.pem", s.dir), context.allocator)
		assert(ke == nil)
		defer delete(key)
		// The store owns the credential from here on: it must come from an
		// allocator that outlives the request.
		next, error := tls.credential_create(cert, key, {}, context.allocator)
		assert(error == .None)
		assert(tls.credential_store_replace(s.store, &next).kind == .None)
	}
	if s.mode == "policy" {
		s.ticket.policy_epoch += 1
	}
}

session_read :: proc(op: ^net.Async_Operation) {
	s := cast(^Session)op.user_data
	assert(op.result.err == nil && op.result.count > 0)
	s.used += op.result.count
	if !strings.contains(string(s.request[:s.used]), "\r\n\r\n") {
		assert(s.used < len(s.request))
		assert(net.async_read(tls.server_async_connection(&s.server), &s.read, s.request[s.used:], time.tick_add(time.tick_now(), 5 * time.Second)) == nil)
		return
	}
	assert(strings.has_prefix(string(s.request[:s.used]), "GET / HTTP/1.1\r\n"))
	if s.state.count == 0 {
		apply(s.state)
	}
	s.state.count += 1
	s.write = {
		callback  = session_written,
		user_data = s,
	}
	assert(net.async_write(tls.server_async_connection(&s.server), &s.write, transmute([]u8)string(RESPONSE), time.tick_add(time.tick_now(), 5 * time.Second)) == nil)
}

session_handshake :: proc(op: ^tls.Server_Async_Handshake_Operation) {
	s := cast(^Session)op.user_data
	assert(op.err == nil && op.result.kind == .None)
	state := tls.server_async_connection_state(&s.server)
	assert(state.handshake_complete && state.negotiated_protocol == "http/1.1")
	assert(state.peer_identity.authenticated == s.state.identity && state.peer_identity.certificate_sha256 == s.state.expected)
	if state.resumed {
		s.state.resumed += 1
	} else {
		s.state.full += 1
	}
	s.read = {
		callback  = session_read,
		user_data = s,
	}
	assert(net.async_read(tls.server_async_connection(&s.server), &s.read, s.request[:], time.tick_add(time.tick_now(), 5 * time.Second)) == nil)
}

Async_Client :: struct {
	owner:           tls.Async_Conn,
	tcp:             nbio.TCP_Async_Connection,
	hs:              tls.Async_Handshake_Operation,
	read, close:     net.Async_Operation,
	bytes:           [2]u8,
	n:               int,
	resumed, closed: bool,
}

async_closed :: proc(op: ^net.Async_Operation) {
	s := cast(^Async_Client)op.user_data
	assert(op.result.err == nil)
	s.closed = true
}

async_read :: proc(op: ^net.Async_Operation) {
	s := cast(^Async_Client)op.user_data
	assert(op.result.err == nil && op.result.count > 0)
	s.n += op.result.count
	if s.n == 2 {
		assert(string(s.bytes[:]) == "OK")
		s.close = {
			callback  = async_closed,
			user_data = s,
		}
		assert(net.async_close(tls.async_connection(&s.owner), &s.close) == nil)
	} else {
		assert(net.async_read(tls.async_connection(&s.owner), &s.read, s.bytes[s.n:]) == nil)
	}
}

async_handshake :: proc(op: ^tls.Async_Handshake_Operation) {
	s := cast(^Async_Client)op.user_data
	assert(op.err == nil)
	assert(tls.async_connection_state(&s.owner).resumed == s.resumed)
	s.read = {
		callback  = async_read,
		user_data = s,
	}
	assert(
		net.async_read(tls.async_connection(&s.owner), &s.read, s.bytes[:], time.tick_add(time.tick_now(), 5 * time.Second)) ==
		nil,
	)
}

main :: proc() {
	assert(len(os.args) == 4)
	dir, mode, policy := os.args[1], os.args[2], os.args[3]
	root: tls.Root_Pool
	assert(tls.root_pool_load_file(&root, fmt.tprintf("%s/root.pem", dir)) == nil)
	defer tls.root_pool_destroy(&root)
	if mode == "client" || mode == "client-mtls" || mode == "client-async" || mode == "client-async-mtls" {
		client_store: ^tls.Credential_Store
		if mode == "client-mtls" || mode == "client-async-mtls" {
			client_store = load_store(dir, "client")
		}
		defer if client_store != nil {
			tls.credential_store_destroy(&client_store)
		}
		endpoint, valid := net.parse_endpoint(policy)
		assert(valid)
		session: tls.Session
		defer tls.session_clear(&session)
		for i in 0 ..< 2 {
			if mode == "client-async" || mode == "client-async-mtls" {
				assert(nbio.acquire_thread_event_loop() == nil)
				socket, e := net.dial_tcp(policy)
				assert(e == nil)
				s := Async_Client {
					resumed = i == 1,
				}
				assert(nbio.tcp_async_connection_init(&s.tcp, socket) == nil)
				config := tls.Config {
					client_credentials = client_store,
					server_name        = "localhost",
					root_cas           = root.roots[:root.count],
					session            = &session,
					remember_tickets   = true,
					alpn_protocols     = []string{"http/1.1"},
				}
				assert(
					tls.async_client(&s.owner, nbio.tcp_async_connection(&s.tcp), nbio.async_executor(), config) ==
					nil,
				)
				s.hs = {
					callback  = async_handshake,
					user_data = &s,
				}
				assert(tls.async_handshake(&s.owner, &s.hs) == nil)
				assert(nbio.run() == nil)
				assert(s.closed)
				nbio.release_thread_event_loop()
				fmt.println("PASS native async", i)
				continue
			}
			client: tls.Conn
			error := tls.dial(
				&client,
				"127.0.0.1",
				int(endpoint.port),
				{
					client_credentials = client_store,
					server_name = "localhost",
					root_cas = root.roots[:root.count],
					session = &session,
					remember_tickets = true,
					alpn_protocols = []string{"http/1.1"},
				},
			)
			assert(error == nil)
			assert(tls.connection_state(&client).resumed == (i == 1))
			buffer: [2]u8
			at := 0
			for at < 2 {n, re := tls.read(&client, buffer[at:]); assert(re == nil && n > 0); at += n}
			assert(string(buffer[:]) == "OK")
			tls.conn_close(&client)
			fmt.println("PASS native client", i)
		}
		return
	}
	owner := load_store(dir, "server")
	defer tls.credential_store_destroy(&owner)
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	ticket := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
	}
	s := State {
		keys     = &keys,
		mode     = mode,
		store    = owner,
		dir      = dir,
		ticket   = &ticket,
		identity = policy == "mtls",
	}
	if s.identity {
		client := load_store(dir, "client")
		lease, e := tls.credential_store_acquire(client)
		assert(e.kind == .None)
		fingerprint, fe := tls.credential_store_fingerprint(client, lease)
		assert(fe.kind == .None)
		s.expected = fingerprint
		_ = tls.credential_store_release(client, &lease)
		tls.credential_store_destroy(&client)
	}
	auth := tls.Client_Auth_Config {
		mode  = .Require,
		roots = root.roots[:root.count],
	}
	config := tls.Server_Async_Config {
		store      = owner,
		handshake  = {tickets = &ticket},
		parameters = {alpn_protocols = []string{"http/1.1"}},
	}
	if policy == "mtls" {
		config.handshake.client_auth = &auth
	}
	listener, le := net.listen_tcp({address = net.IP4_Loopback, port = 0})
	assert(le == nil)
	defer net.close(listener)
	address, ae := net.bound_endpoint(listener)
	assert(ae == nil)
	fmt.printf("READY 127.0.0.1:%d\n", address.port)
	assert(nbio.acquire_thread_event_loop() == nil)
	defer nbio.release_thread_event_loop()
	// Every client connects twice, one connection after the other: the second
	// one offers the ticket the first one received.
	for _ in 0 ..< 2 {
		socket, _, accept_error := net.accept_tcp(listener)
		assert(accept_error == nil)
		session := new(Session)
		defer free(session)
		session.state = &s
		assert(nbio.tcp_async_connection_init(&session.tcp, socket) == nil)
		assert(tls.server_async_server(&session.server, nbio.tcp_async_connection(&session.tcp), nbio.async_executor(), config, context.allocator) == nil)
		session.handshake = {
			callback  = session_handshake,
			user_data = session,
		}
		assert(tls.server_async_handshake(&session.server, &session.handshake, time.time_add(time.now(), 10 * time.Second)) == nil)
		assert(nbio.run() == nil)
		assert(session.closed)
	}
	fmt.printf("RESULT requests=%d full=%d resumed=%d\n", s.count, s.full, s.resumed)
	if mode == "credential" || mode == "policy" {
		assert(s.count == 2 && s.full == 2 && s.resumed == 0)
	} else {
		assert(s.count == 2 && s.full == 1 && s.resumed == 1)
	}
}
