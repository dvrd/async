package async

import "core:log"
import "core:mem"
import "core:net"
import "core:sync"
@(require) import "core:sys/linux"
@(require) import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import exchange "http/exchange"
import signal_api "signal"

// The send buffer getsockopt reports. Linux doubles SO_SNDBUF and may clamp
// it (net.core.wmem_max), so the cap is compared with a socket that asked for
// the same size, never with the number itself.
server_send_buffer_of :: proc(socket: net.TCP_Socket) -> (int, bool) {
	value: i32
	when ODIN_OS == .Linux {
		length := u32(size_of(value))
		SOL_SOCKET :: 1
		SO_SNDBUF :: 7
		if linux.syscall(linux.SYS_getsockopt, linux.Fd(socket), SOL_SOCKET, SO_SNDBUF, &value, &length) < 0 {
			return 0, false
		}
	} else {
		length := posix.socklen_t(size_of(value))
		if posix.getsockopt(posix.FD(socket), posix.SOL_SOCKET, .SNDBUF, &value, &length) != .OK {
			return 0, false
		}
	}

	return int(value), true
}

// An accepted socket asks for SERVER_SEND_BUFFER. The kernel may double or
// clamp that, which a second socket that asks for the same size shows.
@(test)
server_caps_an_accepted_sockets_send_buffer :: proc(t: ^testing.T) {
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	if !testing.expectf(t, listen_error == nil, "listen: %v", listen_error) {
		return
	}
	defer net.close(listener)
	endpoint, bound_error := net.bound_endpoint(listener)
	if !testing.expect_value(t, bound_error, net.Socket_Info_Error.None) {
		return
	}
	client, dial_error := net.dial_tcp({net.IP4_Loopback, endpoint.port})
	if !testing.expectf(t, dial_error == nil, "dial: %v", dial_error) {
		return
	}
	defer net.close(client)
	accepted, _, accept_error := net.accept_tcp(listener)
	if !testing.expect_value(t, accept_error, net.Accept_Error.None) {
		return
	}
	defer net.close(accepted)

	system, system_ok := server_send_buffer_of(accepted)
	testing.expect(t, system_ok, "getsockopt SO_SNDBUF before the cap")
	server_limit_send_buffer(accepted)
	capped, capped_ok := server_send_buffer_of(accepted)
	testing.expect(t, capped_ok, "getsockopt SO_SNDBUF after the cap")
	option_error := net.set_option(client, .Send_Buffer_Size, SERVER_SEND_BUFFER)
	testing.expect_value(t, option_error, net.Socket_Option_Error.None)
	asked, asked_ok := server_send_buffer_of(client)
	testing.expect(t, asked_ok, "getsockopt SO_SNDBUF on a socket that asked for the cap")
	log.infof("send buffers: the system's %d, the accepted socket %d, a socket that asks for %d gets %d", system, capped, SERVER_SEND_BUFFER, asked)
	testing.expectf(t, capped == asked, "the accepted socket has %d bytes; a socket that asks for %d gets %d (the system's was %d)", capped, SERVER_SEND_BUFFER, asked, system)
	if asked != system {
		testing.expectf(t, capped != system, "the cap left the system's %d bytes", system)
	}
}

// A socket server_admit closed, or still open when the call returned it.
server_socket_open :: proc(socket: net.TCP_Socket) -> bool {
	return posix.fcntl(posix.FD(socket), .GETFD) >= 0
}

// One accepted socket, closed by the caller unless server_admit already did.
server_accepted :: proc(t: ^testing.T) -> (net.TCP_Socket, bool) {
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	if !testing.expectf(t, listen_error == nil, "listen: %v", listen_error) {
		return {}, false
	}
	defer net.close(listener)
	endpoint, bound_error := net.bound_endpoint(listener)
	if !testing.expect_value(t, bound_error, net.Socket_Info_Error.None) {
		return {}, false
	}
	client, dial_error := net.dial_tcp({net.IP4_Loopback, endpoint.port})
	if !testing.expectf(t, dial_error == nil, "dial: %v", dial_error) {
		return {}, false
	}
	defer net.close(client)
	accepted, _, accept_error := net.accept_tcp(listener)
	if !testing.expect_value(t, accept_error, net.Accept_Error.None) {
		return {}, false
	}

	return accepted, true
}

// The handshake cap closes a TLS connection at accept once max_handshakes are
// in progress, and gives the slot back when the connection is not started.
// Cleartext does not take a slot.
@(test)
server_closes_a_handshake_past_the_cap :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s._allocator = context.allocator
	s._max = 1
	s._config.max_handshakes = 1
	s._config.tls = Accept_TLS_Config{}
	s._handshakes = 1
	past, ok := server_accepted(t)
	if !ok {
		return
	}
	server_admit(s, past)
	if server_socket_open(past) {
		net.close(past)
		testing.expect(t, false, "a handshake past the cap was closed")
	}
	testing.expect_value(t, s._handshakes, 1)

	s._handshakes = 0
	taken: net.TCP_Socket
	taken, ok = server_accepted(t)
	if !ok {
		return
	}
	// No signal: the connection is refused after the slot is reserved, and the
	// reserve is given back.
	server_admit(s, taken)
	if server_socket_open(taken) {
		net.close(taken)
		testing.expect(t, false, "a handshake that was not started was closed")
	}
	testing.expect_value(t, s._handshakes, 0)

	s._config.tls = {}
	s._handshakes = 1
	clear: net.TCP_Socket
	clear, ok = server_accepted(t)
	if !ok {
		return
	}
	server_admit(s, clear)
	if server_socket_open(clear) {
		net.close(clear)
		testing.expect(t, false, "cleartext was still refused, for want of a signal")
	}
	testing.expect_value(t, s._handshakes, 1)
}

// Defaults, the TLS that HTTP/3 needs, and the budget the HTTP/1.1 facade
// takes from the server's.
@(test)
server_config_fills_defaults_and_refuses_http3_without_tls :: proc(t: ^testing.T) {
	resolved, valid := server_config_resolve(nil, {})
	testing.expect(t, valid, "the zero configuration is valid")
	testing.expect_value(t, resolved.protocols, bit_set[Protocol]{.HTTP1, .H2})
	testing.expect_value(t, resolved.backlog, 128)
	testing.expect(t, resolved.allocator.procedure != nil, "an allocator")

	_, valid = server_config_resolve(nil, {protocols = {.H3}})
	testing.expect(t, !valid, "HTTP/3 needs TLS")
	_, valid = server_config_resolve(nil, {tls = Accept_TLS_Config{}})
	testing.expect(t, !valid, "TLS needs a credential store")
	_, valid = server_config_resolve(nil, {backlog = -1})
	testing.expect(t, !valid, "a negative backlog")
	_, valid = server_config_resolve(nil, {quic_port = 70000})
	testing.expect(t, !valid, "a port out of range")
	testing.expect_value(t, resolved.max_connections_per_address, 0)
	testing.expect_value(t, resolved.max_handshakes, SERVER_DEFAULT_HANDSHAKES)
	testing.expect_value(t, resolved.memory_limit, i64(0))
	_, valid = server_config_resolve(nil, {memory_limit = -1})
	testing.expect(t, !valid, "a negative memory limit")
	resolved, valid = server_config_resolve(nil, {memory_limit = 4096})
	testing.expect(t, valid && resolved.memory_limit == 4096, "an explicit memory limit")
	_, valid = server_config_resolve(nil, {http3 = {handshake_admit = server_test_handshake_admit}})
	testing.expect(t, !valid, "the server sets the HTTP/3 handshake hook")
	resolved, valid = server_config_resolve(nil, {max_handshakes = -1})
	testing.expect(t, valid && resolved.max_handshakes == -1, "a negative handshake cap is off")
	resolved, valid = server_config_resolve(nil, {max_handshakes = 4})
	testing.expect(t, valid && resolved.max_handshakes == 4, "an explicit handshake cap")
	_, valid = server_config_resolve(nil, {max_connections_per_address = -1})
	testing.expect(t, !valid, "a negative per-address limit")

	limits := Budget_Limits {
		streams = 3,
	}
	resolved, valid = server_config_resolve(nil, {connection_limits = limits, http1 = {max_requests = 7}})
	testing.expect(t, valid && resolved.http1.connection_limits == limits, "HTTP/1.1 takes the connection limits")
	testing.expect_value(t, resolved.http1.max_requests, 7)
	// The per-protocol fields the server does not own pass through.
	resolved, valid = server_config_resolve(nil, {http1 = {request_limits = limits}, http2 = {request_limits = limits}})
	testing.expect(t, valid && resolved.http1.request_limits == limits && resolved.http2.request_limits == limits, "request limits pass through")
}

// A nested field the server sets itself is the caller's to leave zero: a
// value there is refused, never silently overwritten (docs/configs.md
// section 4).
@(test)
server_config_refuses_fields_it_owns :: proc(t: ^testing.T) {
	scope, created := budget_create_root({bytes = 1 << 20, streams = 4, jobs = 4})
	testing.expect_value(t, created, Budget_Error.None)
	defer budget_release_scope(&scope)
	store := (^Credential_Store)(uintptr(8))
	alpn := []string{ALPN_HTTP1}
	for config in ([]Server_Config {
			{http1 = {scope = scope}},
			{http1 = {connection_limits = {bytes = 1}}},
			{http2 = {scope = scope}},
			{http2 = {connection_limits = {bytes = 1}}},
			{http3 = {endpoint = {net.IP4_Loopback, 4433}}},
			{tls = Accept_TLS_Config{store = store, alpn = alpn}},
			{tls = Accept_TLS_Config{store = store, require_alpn = true}},
		}) {
		_, valid := server_config_resolve(nil, config)
		testing.expectf(t, !valid, "%v is refused", config)
	}
}

// ALPN in server preference order, and the facade each connection gets.
@(test)
server_dispatches_by_alpn_and_prior_knowledge :: proc(t: ^testing.T) {
	alpn, count := server_alpn({.HTTP1, .H2, .H3})
	testing.expect(t, count == 2 && alpn[0] == ALPN_H2 && alpn[1] == ALPN_HTTP1, "h2 first, then http/1.1")
	alpn, count = server_alpn({.HTTP1})
	testing.expect(t, count == 1 && alpn[0] == ALPN_HTTP1, "http/1.1 only")

	// Cleartext: HTTP/2 only with prior knowledge, when nothing else is offered.
	testing.expect_value(t, server_choose({.HTTP1, .H2}, false, ""), Protocol.HTTP1)
	testing.expect_value(t, server_choose({.H2}, false, ""), Protocol.H2)
	testing.expect_value(t, server_choose({.H2, .H3}, false, ""), Protocol.H2)
	// TLS: what ALPN chose; a client that offered nothing gets HTTP/1.1 when
	// it is offered.
	testing.expect_value(t, server_choose({.HTTP1, .H2}, true, ALPN_H2), Protocol.H2)
	testing.expect_value(t, server_choose({.HTTP1, .H2}, true, ALPN_HTTP1), Protocol.HTTP1)
	testing.expect_value(t, server_choose({.HTTP1, .H2}, true, ""), Protocol.HTTP1)
	testing.expect_value(t, server_choose({.H2}, true, ""), Protocol.H2)
}

// Saba's accept policy: a listener error is fatal, a lost connection is
// retried at once, an exhausted resource after a pause.
@(test)
server_accept_errors_follow_sabas_policy :: proc(t: ^testing.T) {
	failure :: proc(cause: net.Accept_Error) -> Error {
		return {kind = .Network_Error, network_cause = cause}
	}
	testing.expect_value(t, server_accept_action({kind = .Invalid_Socket}, true), Server_Accept_Action.Fatal)
	testing.expect_value(t, server_accept_action(failure(.Not_Listening), true), Server_Accept_Action.Fatal)
	testing.expect_value(t, server_accept_action(failure(.Invalid_Argument), true), Server_Accept_Action.Fatal)
	testing.expect_value(t, server_accept_action(failure(.Aborted), false), Server_Accept_Action.Retry)
	testing.expect_value(t, server_accept_action(failure(.Network_Unreachable), false), Server_Accept_Action.Retry)
	testing.expect_value(t, server_accept_action(failure(.Unsupported_Socket), false), Server_Accept_Action.Fatal)
	testing.expect_value(t, server_accept_action(failure(.Unsupported_Socket), true), Server_Accept_Action.Retry)
	testing.expect_value(t, server_accept_action(failure(.Insufficient_Resources), true), Server_Accept_Action.Backoff)
}

// The accessors read whichever request the record carries.
@(test)
server_request_accessors_read_each_protocol :: proc(t: ^testing.T) {
	h1 := H1_Request {
		method         = "POST",
		path           = "/upload?x=1",
		authority      = "example.invalid",
		scheme         = "http",
		headers        = {{"Content-Type", "text/plain"}, {"X-Two", "2"}},
		content_length = -1,
		upgrade        = "websocket",
	}
	record := Server_Request {
		_via = Server_H1{nil, &h1},
	}
	r := &record
	testing.expect_value(t, request_protocol(r), Protocol.HTTP1)
	testing.expect_value(t, request_method(r), "POST")
	testing.expect_value(t, request_path(r), "/upload?x=1")
	testing.expect_value(t, request_authority(r), "example.invalid")
	testing.expect_value(t, request_scheme(r), "http")
	testing.expect_value(t, request_upgrade(r), "websocket")
	testing.expect_value(t, request_content_length(r), i64(-1))
	value, found := request_header(r, "content-type")
	testing.expect(t, found && value == "text/plain", "a field found without case")
	_, found = request_header(r, "missing")
	testing.expect(t, !found, "a missing field")
	iter, seen := 0, 0
	for header in request_headers_next(r, &iter) {
		testing.expect(t, header.name != "", "a field")
		seen += 1
	}
	testing.expect_value(t, seen, 2)
	testing.expect(t, request_trailers(r) == nil, "HTTP/1.1 has no trailers")
	testing.expect(t, !request_closed(r) && !request_reset(r), "open")
	testing.expect_value(t, response_trailers(cast(^Server_Response)r, nil).kind, Error_Kind.Unsupported)

	h2 := H2_Request {
		method         = "GET",
		scheme         = "https",
		authority      = "example.invalid",
		path           = "/",
		protocol       = "websocket",
		headers        = {{"accept", "*/*"}},
		trailers       = {{"x-sum", "1"}},
		content_length = 12,
		closed         = true,
		reset          = true,
	}
	record = {
		_via = Server_H2{nil, &h2},
	}
	testing.expect_value(t, request_protocol(r), Protocol.H2)
	testing.expect_value(t, request_upgrade(r), "websocket")
	testing.expect_value(t, request_content_length(r), i64(12))
	testing.expect_value(t, len(request_trailers(r)), 1)
	testing.expect(t, request_closed(r) && request_reset(r), "closed by a reset")

	h3 := H3_Request {
		method = "HEAD",
		path   = "/h3",
		scheme = "https",
	}
	record = {
		_via = Server_H3{nil, &h3},
	}
	testing.expect_value(t, request_protocol(r), Protocol.H3)
	testing.expect_value(t, request_method(r), "HEAD")
	testing.expect_value(t, request_path(r), "/h3")
}

Server_Test_Calls :: struct {
	calls:          int,
	closed, reset:  bool,
	// The exchange the handler answers with on its first call.
	x:              ^exchange.Exchange,
}

server_test_handler :: proc(r: ^Server_Request, w: ^Server_Response, user: rawptr) -> Resume_Result {
	seen := cast(^Server_Test_Calls)user
	seen.calls += 1
	seen.closed, seen.reset = request_closed(r), request_reset(r)
	if seen.calls == 1 {
		// What response_send records for HTTP/1.1.
		r._exchange = seen.x
	}

	return .Done if request_closed(r) else .Waiting
}

// The HTTP/1.1 adapter holds the facade's handler until the response
// exchange ended, then calls the handler once more with request_closed, and a
// connection that ends first closes and resets the request.
@(test)
server_h1_adapter_reports_the_end_of_a_request :: proc(t: ^testing.T) {
	seen: Server_Test_Calls
	x: exchange.Exchange
	seen.x = &x
	s := Server {
		_handler = server_test_handler,
		_user    = &seen,
	}
	conn := Server_Connection {
		server = &s,
	}
	request := H1_Request {
		method = "GET",
	}

	x.state = .Producing
	testing.expect_value(t, server_h1_handler(nil, &request, &conn), Resume_Result.Waiting)
	testing.expect(t, conn.active && !seen.closed, "the request is open")
	x.state = .Finishing
	testing.expect_value(t, server_h1_handler(nil, &request, &conn), Resume_Result.Waiting)
	testing.expect(t, !seen.closed, "still open while the response is written")
	x.state = .Complete
	testing.expect_value(t, server_h1_handler(nil, &request, &conn), Resume_Result.Done)
	testing.expect(t, seen.closed && !seen.reset, "closed after its response, not reset")
	testing.expect(t, !conn.active && conn.request._exchange == nil, "the record was released")
	testing.expect_value(t, seen.calls, 3)

	// A failed response closes and resets.
	seen.calls = 0
	x.state = .Producing
	_ = server_h1_handler(nil, &request, &conn)
	x.state = .Failed
	testing.expect_value(t, server_h1_handler(nil, &request, &conn), Resume_Result.Done)
	testing.expect(t, seen.closed && seen.reset, "a failed response resets")

	// The connection ended with the request open.
	seen.calls = 0
	x.state = .Producing
	_ = server_h1_handler(nil, &request, &conn)
	server_h1_abandon(&conn)
	testing.expect(t, seen.calls == 2 && seen.closed && seen.reset, "the handler saw the reset")
	testing.expect(t, !conn.active, "released")
	server_h1_abandon(&conn)
	testing.expect_value(t, seen.calls, 2)
}

// response_bytes refuses, before it allocates, a request it cannot answer:
// no record, one already answered (response_send, an answer the server
// owns), one that closed.
@(test)
response_bytes_refuses_an_answered_or_closed_request :: proc(t: ^testing.T) {
	// A nil response is a handle that was never begun (docs/errors.md row 2);
	// a nil body passed with a valid one is a bad argument.
	testing.expect_value(t, response_bytes(nil, 200, nil).kind, Error_Kind.Not_Initialized)
	testing.expect_value(t, response_text(nil, 200, "").kind, Error_Kind.Not_Initialized)
	testing.expect_value(t, response_trailers(nil, nil).kind, Error_Kind.Not_Initialized)
	body: Exchange_Body
	testing.expect_value(t, response_send(nil, &body).kind, Error_Kind.Not_Initialized)
	testing.expect_value(t, response_exchange_init(nil, &body).kind, Error_Kind.Not_Initialized)
	record: Server_Request
	w := cast(^Server_Response)&record
	testing.expect_value(t, response_send(w, nil).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, response_exchange_init(w, nil).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, response_bytes(w, 200, nil).kind, Error_Kind.Not_Initialized)

	h2 := H2_Request{}
	record = {
		_via      = Server_H2{nil, &h2},
		_answered = true,
	}
	testing.expect_value(t, response_bytes(w, 200, nil).kind, Error_Kind.Wrong_Phase)
	record = {
		_via   = Server_H2{nil, &h2},
		_owned = true,
	}
	testing.expect_value(t, response_text(w, 200, "again").kind, Error_Kind.Wrong_Phase)
	h1 := H1_Request{}
	x: exchange.Exchange
	record = {
		_via      = Server_H1{nil, &h1},
		_exchange = &x,
	}
	testing.expect_value(t, response_bytes(w, 200, nil).kind, Error_Kind.Wrong_Phase)

	h2.closed = true
	record = {
		_via = Server_H2{nil, &h2},
	}
	testing.expect_value(t, response_text(w, 200, "late").kind, Error_Kind.Closed)
	testing.expect(t, !record._owned && record._answer.state == .Uninitialized, "nothing was kept")
}

Server_Owned_Calls :: struct {
	calls: int,
	// The answer the handler marks owned by the server, as response_bytes does.
	owned: bool,
}

server_owned_handler :: proc(r: ^Server_Request, w: ^Server_Response, user: rawptr) -> Resume_Result {
	seen := cast(^Server_Owned_Calls)user
	seen.calls += 1
	r._owned = seen.owned

	return .Done
}

// After an answer the server owns, the handler's .Done does not abandon the
// request: the server holds it without calling the handler again and releases
// it once it closed. Without one, .Done stays an abandon.
@(test)
server_holds_a_request_it_answered :: proc(t: ^testing.T) {
	seen := Server_Owned_Calls {
		owned = true,
	}
	s := Server {
		_handler = server_owned_handler,
		_user    = &seen,
	}
	h2 := H2_Request{}
	record := Server_Request {
		_via = Server_H2{nil, &h2},
	}
	testing.expect_value(t, server_call(&s, &record), Resume_Result.Waiting)
	testing.expect(t, record._finished, "the handler finished")
	testing.expect_value(t, server_call(&s, &record), Resume_Result.Waiting)
	h2.closed = true
	testing.expect_value(t, server_call(&s, &record), Resume_Result.Done)
	testing.expect_value(t, seen.calls, 1)
	server_answer_release(&record)
	testing.expect(t, !record._owned, "released")

	seen = {}
	h2 = {}
	record = {
		_via = Server_H2{nil, &h2},
	}
	testing.expect_value(t, server_call(&s, &record), Resume_Result.Done)
	testing.expect(t, !record._finished, "an abandon")

	// HTTP/1.1: held until the response exchange completed, or until the
	// connection ended under it.
	seen = {owned = true}
	x: exchange.Exchange
	conn := Server_Connection {
		server = &s,
	}
	request := H1_Request {
		method = "GET",
	}
	x.state = .Producing
	testing.expect_value(t, server_h1_handler(nil, &request, &conn), Resume_Result.Waiting)
	// What response_send records for HTTP/1.1.
	conn.request._exchange = &x
	testing.expect(t, conn.active && conn.request._finished, "held")
	x.state = .Complete
	testing.expect_value(t, server_h1_handler(nil, &request, &conn), Resume_Result.Done)
	testing.expect(t, !conn.active && seen.calls == 1, "released without another call")

	seen.calls = 0
	x.state = .Producing
	testing.expect_value(t, server_h1_handler(nil, &request, &conn), Resume_Result.Waiting)
	server_h1_abandon(&conn)
	testing.expect(t, !conn.active && seen.calls == 1, "released when the connection ended")
}

// Server_Config.websocket advertises extended CONNECT on HTTP/2 and HTTP/3,
// and server_websocket_accept refuses what is not a request record.
@(test)
server_websocket_settings_and_arguments :: proc(t: ^testing.T) {
	resolved, valid := server_config_resolve(nil, {websocket = true})
	testing.expect(t, valid, "valid")
	testing.expect(t, resolved.http2.enable_connect_protocol, "HTTP/2 advertises extended CONNECT")
	testing.expect(t, resolved.http3.enable_connect_protocol, "HTTP/3 advertises extended CONNECT")
	resolved, _ = server_config_resolve(nil, {})
	testing.expect(t, !resolved.http2.enable_connect_protocol && !resolved.http3.enable_connect_protocol, "off by default")

	session: WS_Session
	record, other: Server_Request
	testing.expect_value(t, server_websocket_accept(nil, nil, {}, &session, {}).kind, Error_Kind.Invalid_Config)
	testing.expect_value(
		t,
		server_websocket_accept(&record, cast(^Server_Response)&other, {}, &session, {}).kind,
		Error_Kind.Invalid_Config,
	)
	h2 := H2_Request {
		closed = true,
	}
	record = {
		_via = Server_H2{nil, &h2},
	}
	testing.expect_value(t, server_websocket_accept(&record, cast(^Server_Response)&record, {}, &session, {}).kind, Error_Kind.Closed)
}

// request_failure says why request_reset is true (docs/errors.md, D3): zero
// for an open request or a clean end, the reason of a reset one. A server
// that never began has no failure.
@(test)
request_failure_says_why_it_was_reset :: proc(t: ^testing.T) {
	testing.expect_value(t, request_failure(nil), Error{})
	conn := H1_Server_Connection{}
	request := H1_Request{}
	record := Server_Request {
		_via = Server_H1{&conn, &request},
	}
	testing.expect_value(t, request_failure(&record), Error{})
	record._closed = true
	testing.expect_value(t, request_failure(&record), Error{})
	_, read := request_body_read(&record, nil)
	testing.expect_value(t, read.kind, Error_Kind.Closed)
	record._reset = true
	record._reason = {kind = .Peer_Closed}
	testing.expect_value(t, request_failure(&record).kind, Error_Kind.Peer_Closed)
	_, read = request_body_read(&record, nil)
	testing.expect_value(t, read.kind, Error_Kind.Peer_Closed)

	s: Server
	testing.expect_value(t, server_failure(&s), Server_Failure{})
}

// Runs check once from the resume of a task on a fresh runtime, so it may arm
// waits and sleeps as a driver does. The unit tests of failed waits use it:
// check records what it saw in p.yields and p.error, and the test thread
// asserts on them.
Wait_Probe :: struct {
	r:     Runtime,
	task:  Task,
	t:     ^testing.T,
	check:  proc(p: ^Wait_Probe),
	yields: int,
	error:  Error,
	flag:   bool,
	done:   sync.Sema,
}

run_on_task :: proc(t: ^testing.T, check: proc(p: ^Wait_Probe)) -> (yields: int, error: Error, flag: bool) {
	p := new(Wait_Probe)
	defer free(p)
	p.t, p.check = t, check
	testing.expect(t, init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 4}).kind == .None)
	testing.expect(t, start(&p.r).kind == .None)
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^Wait_Probe)data
			p.check(p)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^Wait_Probe)data).done)},
	}
	testing.expect(t, spawn(&p.r, &p.task).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 5 * time.Second), "the check ran")
	testing.expect(t, wait_idle(&p.r).kind == .None)
	shutdown(&p.r)
	testing.expect(t, join(&p.r).kind == .None)
	testing.expect(t, destroy(&p.r).kind == .None)

	return p.yields, p.error, p.flag
}

// A Stream whose wait cannot be armed: valid enough for the drivers, but
// stream_wait refuses it (no runtime).
failing_wait_stream :: proc(s: ^Stream) {
	s^ = {}
	s._self = s
	s._phase = .Closing
}

// An aborted connection whose Stream cannot be waited on retires on its first
// resume: stream_teardown ends at once. Before plan 036 it slept
// STREAM_WAIT_RETRY (10 ms) between looks, resuming for as long as the Stream
// took to settle.
@(test)
server_connection_retires_an_unwaitable_stream_at_once :: proc(t: ^testing.T) {
	calls, _, finished := run_on_task(t, proc(p: ^Wait_Probe) {
		s := new(Server)
		defer free(s)
		s._runtime = &p.r
		conn := new(Server_Connection)
		defer free(conn)
		conn.server = s
		failing_wait_stream(&conn.stream)
		conn.aborted = true
		conn.phase = .Quiesce
		for p.yields < 8 {
			p.yields += 1
			if server_connection_resume(conn) == .Done {
				break
			}
		}
		p.flag = conn.phase == .Finished
	})
	testing.expect_value(t, calls, 1)
	testing.expect(t, finished, "the connection finished")
}

// server_stream_wait returns a wait it could not arm as an error, not as a
// yield: the connection then aborts instead of resuming in a loop.
@(test)
server_stream_wait_reports_a_failed_wait :: proc(t: ^testing.T) {
	yields, error, _ := run_on_task(t, proc(p: ^Wait_Probe) {
		stream: Stream
		failing_wait_stream(&stream)
		result, error := server_stream_wait(&p.r, &stream)
		if result == .Yield {
			p.yields += 1
		}
		p.error = error
	})
	testing.expect_value(t, yields, 0)
	testing.expect_value(t, error.kind, Error_Kind.Not_Initialized)
}

// A non-nil value the configuration refuses. The server fills this hook itself.
server_test_handshake_admit :: proc(_: rawptr) -> bool {
	return false
}

// server_admit's connection allocation fails here, so a test can see whether
// admit got as far as allocating one. A memory refusal returns before that.
Server_Admit_Probe :: struct {
	allocs: int,
}

server_admit_probe :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	_ = size
	_ = alignment
	_ = old_memory
	_ = old_size
	_ = loc
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		probe := cast(^Server_Admit_Probe)data
		probe.allocs += 1
		return nil, .Out_Of_Memory
	}
	return nil, .Mode_Not_Implemented
}

// Creating a Stream counts its record and its two staging buffers, and
// destroying it gives those bytes back.
@(test)
server_gauge_counts_a_streams_staging :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	source := Load_Source {
		gauge   = &gauge,
		backing = context.allocator,
	}
	allocator := load_allocator(&source)
	staging := 4096
	stream: Stream
	stream._allocator = allocator
	stream._config.staging_bytes = staging
	error := stream_tls_new(&stream)
	testing.expect_value(t, error.kind, .None)
	want := i64(size_of(Stream_TLS) + 2 * staging)
	testing.expect_value(t, sync.atomic_load(&gauge.bytes), want)
	if stream._tls != nil {
		stream_tls_free(stream._tls, allocator)
	}
	testing.expect_value(t, sync.atomic_load(&gauge.bytes), i64(0))
}

// memory_limit zero does not shed and does not refuse. At 95% an idle
// connection is shed and a connection serving a request is not, and the
// accept still proceeds. At 98% the socket is closed before a connection is
// allocated and no handshake slot is taken.
@(test)
server_memory_limit_sheds_idle_and_stops_accepts :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	probe: Server_Admit_Probe
	s._allocator = {procedure = server_admit_probe, data = &probe}
	s._max = 4
	s._config.max_handshakes = 4
	idle := new(Server_Connection)
	defer free(idle)
	busy := new(Server_Connection)
	defer free(busy)
	idle.phase = .Serve_H1
	idle.h1._self = &idle.h1
	idle.h1._phase = .Head
	busy.phase = .Serve_H1
	busy.active = true
	busy.h1._self = &busy.h1
	busy.h1._phase = .Request
	s._connections = make([dynamic]^Server_Connection)
	defer delete(s._connections)
	append(&s._connections, idle)
	append(&s._connections, busy)

	// Off: a huge gauge neither sheds nor refuses. The probe then refuses the
	// allocation, which is how the socket gets closed with no runtime.
	sync.atomic_store(&s._gauge.bytes, i64(1 << 30))
	s._config.memory_limit = 0
	off, ok := server_accepted(t)
	if !ok {
		return
	}
	server_admit(s, off)
	if server_socket_open(off) {
		net.close(off)
		testing.expect(t, false, "the probe closed the socket")
	}
	testing.expect_value(t, probe.allocs, 1)
	testing.expect(t, !sync.atomic_load(&idle.h1._shutdown), "a zero limit shed an idle connection")
	testing.expect(t, !sync.atomic_load(&busy.h1._shutdown), "a zero limit shed a connection serving a request")

	// 95% of 10000 is 9500. Shed, and still try to serve the new socket.
	probe.allocs = 0
	s._config.memory_limit = 10_000
	sync.atomic_store(&s._gauge.bytes, i64(9500))
	shed, ok2 := server_accepted(t)
	if !ok2 {
		return
	}
	server_admit(s, shed)
	if server_socket_open(shed) {
		net.close(shed)
		testing.expect(t, false, "the probe closed the socket at 95%")
	}
	testing.expect_value(t, probe.allocs, 1)
	testing.expect(t, sync.atomic_load(&idle.h1._shutdown), "an idle connection was shed at 95%")
	testing.expect(t, !sync.atomic_load(&busy.h1._shutdown), "a connection serving a request was shed")

	// 98% of 10000 is 9800. Close before allocating, and do not take a slot.
	sync.atomic_store(&idle.h1._shutdown, false)
	probe.allocs = 0
	s._handshakes = 0
	s._config.tls = Accept_TLS_Config{}
	sync.atomic_store(&s._gauge.bytes, i64(9800))
	stopped, ok3 := server_accepted(t)
	if !ok3 {
		return
	}
	server_admit(s, stopped)
	if server_socket_open(stopped) {
		net.close(stopped)
		testing.expect(t, false, "a socket past 98% was closed")
	}
	testing.expect_value(t, probe.allocs, 0)
	testing.expect_value(t, s._handshakes, 0)
	testing.expect(t, sync.atomic_load(&idle.h1._shutdown), "an idle connection was shed at 98%")
	testing.expect(t, !sync.atomic_load(&busy.h1._shutdown), "a connection serving a request was shed at 98%")
}

// HTTP/3 handshakes share the cap. A full cap refuses without counting past
// it. Releasing gives the slot back. The cap off does not count. At 98% the
// Initial is refused and an idle connection is shed.
@(test)
server_h3_handshakes_share_the_cap_and_the_memory_limit :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s._config.max_handshakes = 1
	s._handshakes = 1
	testing.expect(t, !server_h3_handshake_admit(s), "a handshake past the cap")
	testing.expect_value(t, s._handshakes, 1)

	s._handshakes = 0
	testing.expect(t, server_h3_handshake_admit(s), "a handshake under the cap")
	testing.expect_value(t, s._handshakes, 1)
	server_h3_handshake_release(s)
	testing.expect_value(t, s._handshakes, 0)

	s._config.max_handshakes = -1
	s._handshakes = 7
	testing.expect(t, server_h3_handshake_admit(s), "the cap off admits")
	testing.expect_value(t, s._handshakes, 7)
	server_h3_handshake_release(s)
	testing.expect_value(t, s._handshakes, 7)

	idle := new(Server_Connection)
	defer free(idle)
	idle.phase = .Serve_H1
	idle.h1._self = &idle.h1
	idle.h1._phase = .Head
	s._connections = make([dynamic]^Server_Connection)
	defer delete(s._connections)
	append(&s._connections, idle)
	s._config.max_handshakes = 4
	s._handshakes = 0
	s._config.memory_limit = 10_000
	sync.atomic_store(&s._gauge.bytes, i64(9800))
	testing.expect(t, !server_h3_handshake_admit(s), "an Initial past 98%")
	testing.expect_value(t, s._handshakes, 0)
	testing.expect(t, sync.atomic_load(&idle.h1._shutdown), "an idle connection was shed for the Initial")
}

// A server_shutdown from another thread that is still inside its call when
// the server's task finishes and destroys the server: the release waits for
// it before it frees the wake signal, and a shutdown after the release does
// nothing. CI's address sanitizer caught the release freeing the signal under
// a shutdown's wake (h2_reads_one_stream_while_others_stay_unread).
@(test)
server_release_waits_for_a_shutdown_in_progress :: proc(t: ^testing.T) {
	Probe :: struct {
		s:        Server,
		r:        Runtime,
		task:     Task,
		released: bool,
	}
	p := new(Probe)
	defer free(p)
	s := &p.s
	s._self, s._allocator = s, context.allocator
	s._connections = make([dynamic]^Server_Connection, context.allocator)
	created: bool
	s._signal, created = signal_api.create(&p.r, &p.task)
	testing.expect(t, created)

	// The shutdown's caller, between its flag and its wake.
	testing.expect(t, any_thread_enter(&s._gate), "a live server lets a shutdown in")
	releaser := thread.create_and_start_with_poly_data(p, proc(p: ^Probe) {
		server_release(&p.s)
		sync.atomic_store(&p.released, true)
	})
	time.sleep(50 * time.Millisecond)
	testing.expect(t, !sync.atomic_load(&p.released), "the release waited for the shutdown in progress")
	any_thread_leave(&s._gate)
	thread.join(releaser)
	thread.destroy(releaser)
	testing.expect(t, sync.atomic_load(&p.released), "the release finished once the shutdown left")
	testing.expect(t, s._self == nil && s._signal == {}, "the release zeroed the server")
	testing.expect(t, !any_thread_enter(&s._gate), "the gate stays closed after the release")
	server_shutdown(s, {})
	testing.expect(t, !sync.atomic_load(&s._shutdown), "a shutdown after the release did nothing")
}

// The HTTP/3 listener takes the TCP side's client certificates and session
// tickets when its own are nil, and keeps its own when they are set.
@(test)
server_h3_takes_the_tls_client_auth_and_tickets :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	Probe :: struct {
		r:                  Runtime,
		task:               Task,
		s:                  Server,
		config:             Server_Config,
		begin:              Error,
		auth, own_auth:     ^Client_Auth_Config,
		tickets, own:       ^Server_Ticket_Config,
		done:               sync.Sema,
	}
	pem := #load("../tests/e2e/http/v3/testdata/rsa2048-valid.pem")
	store, loaded := credential_store_from_pem(pem, #load("../tests/e2e/http/v3/testdata/rsa2048.pem"), context.allocator)
	testing.expectf(t, loaded.kind == .None, "credentials: %v", loaded)
	defer testing.expect(t, credential_store_destroy(store).kind == .None)
	roots: Root_Pool
	testing.expect(t, root_pool_parse(&roots, pem) == nil)
	defer root_pool_destroy(&roots)
	keys: Server_Ticket_Keys
	testing.expect(t, server_ticket_keys_init(&keys) == nil)
	defer server_ticket_keys_destroy(&keys)
	auth := Client_Auth_Config{mode = .Request, roots = roots.roots[:roots.count]}
	own_auth := Client_Auth_Config{mode = .Disabled}
	tickets := Server_Ticket_Config{keys = &keys, lifetime = time.Hour, policy_epoch = 1}
	own := tickets
	own.policy_epoch = 2

	for inherit in ([]bool{true, false}) {
		p := new(Probe)
		defer free(p)
		p.config = Server_Config {
			endpoint  = {net.IP4_Loopback, 0},
			tls       = Accept_TLS_Config{store = store, client_auth = &auth, tickets = &tickets},
			protocols = {.H3},
		}
		if !inherit {
			p.config.http3.client_auth, p.config.http3.tickets = &own_auth, &own
		}
		testing.expect(t, init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 8}).kind == .None)
		testing.expect(t, start(&p.r).kind == .None)
		p.task = {
			data = p,
			resume = proc(data: rawptr) -> Resume_Result {
				p := cast(^Probe)data
				handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
					return .Done
				}
				p.begin = server_begin(&p.s, &p.task, p.config, handler, nil)
				if p.begin.kind == .None {
					p.auth, p.tickets = p.s._h3._config.client_auth, p.s._h3._config.tickets
					server_destroy(&p.s)
				}
				return .Done
			},
			on_done = proc(data: rawptr) {sync.post(&(cast(^Probe)data).done)},
		}
		testing.expect(t, spawn(&p.r, &p.task).kind == .None)
		testing.expect(t, sync.sema_wait_with_timeout(&p.done, 10 * time.Second), "the server began")
		testing.expect(t, wait_idle(&p.r).kind == .None)
		shutdown(&p.r)
		testing.expect(t, join(&p.r).kind == .None)
		testing.expect(t, destroy(&p.r).kind == .None)
		testing.expectf(t, p.begin.kind == .None, "server_begin: %v", p.begin)
		if inherit {
			testing.expect(t, p.auth == &auth, "HTTP/3 took tls.client_auth")
			testing.expect(t, p.tickets == &tickets, "HTTP/3 took tls.tickets")
		} else {
			testing.expect(t, p.auth == &own_auth, "HTTP/3 kept its own client_auth")
			testing.expect(t, p.tickets == &own, "HTTP/3 kept its own tickets")
		}
	}
}
