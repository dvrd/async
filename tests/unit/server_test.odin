package async

import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "budget"
import http_api "http"
import rt "runtime"
import tls_api "tls"

@(test)
server_date_is_the_current_second :: proc(t: ^testing.T) {
	SERVER_DATE_LAG :: 50 * time.Millisecond
	before := time.time_add(time.now(), -SERVER_DATE_LAG)
	buffer: [http_api.DATE_LENGTH]u8
	got := server_date(buffer[:])
	after := time.now()
	early, late: [http_api.DATE_LENGTH]u8
	testing.expect(
		t,
		got == http_api.date_format(early[:], before) ||
		got == http_api.date_format(late[:], after),
		got,
	)

	clock := server_date_clock()
	testing.expect(t, time.diff(clock, time.now()) >= 0)
	testing.expect(t, time.diff(clock, time.now()) < SERVER_DATE_LAG)
}

@(test)
request_coding_limit_is_the_servers_unless_off :: proc(t: ^testing.T) {
	s: Server
	s._config.max_encoders = 2
	s._coding.max_encoders = 2
	request := Server_Request {
		_server = &s,
	}
	testing.expect(t, request_coding_limit(&request) == &s._coding)
	s._config.max_encoders = -1
	testing.expect(t, request_coding_limit(&request) == nil)
	testing.expect(t, request_coding_limit(&Server_Request{}) == nil)
	testing.expect(t, request_coding_limit(nil) == nil)
}

@(test)
server_config_fills_defaults_and_refuses_http3_without_tls :: proc(t: ^testing.T) {
	resolved, valid := server_config_resolve(nil, {})
	testing.expect(t, valid, "the zero configuration is valid")
	testing.expect_value(t, resolved.protocols, bit_set[Protocol]{.HTTP1, .HTTP2})
	testing.expect_value(t, resolved.backlog, 128)
	testing.expect(t, resolved.allocator.procedure != nil, "an allocator")

	_, valid = server_config_resolve(nil, {protocols = {.HTTP3}})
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
	testing.expect_value(t, resolved.max_connection_duration, time.Duration(0))
	_, valid = server_config_resolve(nil, {max_connection_duration = -1})
	testing.expect(t, !valid, "a negative max_connection_duration")
	aged, aged_valid := server_config_resolve(nil, {max_connection_duration = time.Minute, http2 = {max_connection_duration = time.Second}})
	testing.expect(t, aged_valid, "an explicit max_connection_duration")
	testing.expect_value(t, aged.http1.max_connection_duration, time.Minute)
	testing.expect_value(t, aged.http2.max_connection_duration, time.Second)
	testing.expect_value(t, aged.http3.max_connection_duration, time.Minute)
	resolved, valid = server_config_resolve(nil, {memory_limit = 4096})
	testing.expect(t, valid && resolved.memory_limit == 4096, "an explicit memory limit")
	testing.expect_value(t, resolved.request_bytes, SERVER_DEFAULT_REQUEST_BYTES)
	testing.expect_value(t, resolved.http1.request_bytes, SERVER_DEFAULT_REQUEST_BYTES)
	resolved, valid = server_config_resolve(nil, {request_bytes = REQUEST_BLOCK_BYTES + 1})
	testing.expect(t, valid, "an explicit request cap")
	testing.expect_value(t, resolved.request_bytes, 2 * REQUEST_BLOCK_BYTES)
	testing.expect_value(t, resolved.http1.request_bytes, 2 * REQUEST_BLOCK_BYTES)
	_, valid = server_config_resolve(nil, {request_bytes = -1})
	testing.expect(t, !valid, "a negative request cap")
	_, valid = server_config_resolve(nil, {request_bytes = H1_MAX_REQUEST_BYTES + 1})
	testing.expect(t, !valid, "a request cap past 1 GiB")
	_, valid = server_config_resolve(nil, {request_bytes = 1 << 58})
	testing.expect(t, !valid, "an absurd request cap")
	_, valid = server_config_resolve(nil, {http1 = {request_bytes = REQUEST_BLOCK_BYTES}})
	testing.expect(t, !valid, "the server sets http1.request_bytes")
	_, valid = server_config_resolve(nil, {http3 = {handshake_admit = server_test_handshake_admit}})
	testing.expect(t, !valid, "the server sets the HTTP/3 handshake hook")
	resolved, valid = server_config_resolve(nil, {max_handshakes = -1})
	testing.expect(t, valid && resolved.max_handshakes == -1, "SERVER_HANDSHAKES_OFF is -1")
	resolved, valid = server_config_resolve(nil, {max_handshakes = 4})
	testing.expect(t, valid && resolved.max_handshakes == 4, "an explicit handshake cap")
	resolved, valid = server_config_resolve(nil, {max_handshakes = SERVER_HANDSHAKES_OFF})
	testing.expect(t, valid && resolved.max_handshakes == SERVER_HANDSHAKES_OFF, "SERVER_HANDSHAKES_OFF turns the handshake cap off")
	_, valid = server_config_resolve(nil, {max_handshakes = -2})
	testing.expect(t, !valid, "a negative handshake cap other than SERVER_HANDSHAKES_OFF")
	testing.expect_value(t, resolved.min_handshake_timeout, SERVER_DEFAULT_MIN_HANDSHAKE_TIMEOUT)
	testing.expect_value(t, SERVER_DEFAULT_MIN_HANDSHAKE_TIMEOUT, 2 * time.Second)
	resolved, valid = server_config_resolve(nil, {min_handshake_timeout = 30 * time.Second})
	testing.expect(t, valid && resolved.min_handshake_timeout == 30 * time.Second, "a minimum above the timeout is kept: no scaling")
	_, valid = server_config_resolve(nil, {min_handshake_timeout = -1})
	testing.expect(t, !valid, "a negative minimum handshake timeout")
	_, valid = server_config_resolve(nil, {http3 = {handshake_limit = server_test_handshake_limit}})
	testing.expect(t, !valid, "the server sets the HTTP/3 handshake limit hook")
	_, valid = server_config_resolve(nil, {http3 = {handshake_pressed = server_test_handshake_pressed}})
	testing.expect(t, !valid, "the server sets the HTTP/3 handshake pressure hook")
	_, valid = server_config_resolve(nil, {max_connections_per_address = -1})
	testing.expect(t, !valid, "a negative per-address limit")
	testing.expect_value(t, resolved.max_encoders, CODING_DEFAULT_MAX_ENCODERS)
	resolved, valid = server_config_resolve(nil, {max_encoders = -1})
	testing.expect(t, valid && resolved.max_encoders == -1, "SERVER_ENCODERS_OFF is -1")
	resolved, valid = server_config_resolve(nil, {max_encoders = 3})
	testing.expect(t, valid && resolved.max_encoders == 3, "an explicit coding limit")
	resolved, valid = server_config_resolve(nil, {max_encoders = SERVER_ENCODERS_OFF})
	testing.expect(t, valid && resolved.max_encoders == SERVER_ENCODERS_OFF, "SERVER_ENCODERS_OFF turns the coding limit off")
	_, valid = server_config_resolve(nil, {max_encoders = -2})
	testing.expect(t, !valid, "a negative coding limit other than SERVER_ENCODERS_OFF")

	limits := Budget_Limits {
		streams = 3,
	}
	resolved, valid = server_config_resolve(nil, {connection_limits = limits, http1 = {max_requests = 7}})
	testing.expect(t, valid && resolved.http1.connection_limits == limits, "HTTP/1.1 takes the connection limits")
	testing.expect_value(t, resolved.http1.max_requests, 7)
	resolved, valid = server_config_resolve(nil, {http1 = {request_limits = limits}, http2 = {request_limits = limits}})
	testing.expect(t, valid && resolved.http1.request_limits == limits && resolved.http2.request_limits == limits, "request limits pass through")
}

@(test)
server_config_refuses_fields_it_owns :: proc(t: ^testing.T) {
	scope, created := budget_create_root({bytes = 1 << 20, streams = 4, jobs = 4})
	testing.expect_value(t, created, Budget_Scope_Error.None)
	defer budget_release_scope(&scope)
	store := (^Certificate)(uintptr(8))
	alpn := []string{ALPN_HTTP1}
	for config in ([]Server_Config {
			{http1 = {scope = scope}},
			{http1 = {connection_limits = {bytes = 1}}},
			{http2 = {scope = scope}},
			{http2 = {connection_limits = {bytes = 1}}},
			{http3 = {endpoint = {net.IP4_Loopback, 4433}}},
			{tls = Accept_TLS_Config{certificates = {store}, next_protos = alpn}},
			{tls = Accept_TLS_Config{certificates = {store}, require_alpn = true}},
		}) {
		_, valid := server_config_resolve(nil, config)
		testing.expectf(t, !valid, "%v is refused", config)
	}
}

@(test)
server_dispatches_by_alpn_and_prior_knowledge :: proc(t: ^testing.T) {
	alpn, count := server_alpn({.HTTP1, .HTTP2, .HTTP3})
	testing.expect(t, count == 2 && alpn[0] == ALPN_H2 && alpn[1] == ALPN_HTTP1, "h2 first, then http/1.1")
	alpn, count = server_alpn({.HTTP1})
	testing.expect(t, count == 1 && alpn[0] == ALPN_HTTP1, "http/1.1 only")

	testing.expect_value(t, server_choose({.HTTP1, .HTTP2}, false, ""), Protocol.HTTP1)
	testing.expect_value(t, server_choose({.HTTP2}, false, ""), Protocol.HTTP2)
	testing.expect_value(t, server_choose({.HTTP2, .HTTP3}, false, ""), Protocol.HTTP2)
	testing.expect_value(t, server_choose({.HTTP1, .HTTP2}, true, ALPN_H2), Protocol.HTTP2)
	testing.expect_value(t, server_choose({.HTTP1, .HTTP2}, true, ALPN_HTTP1), Protocol.HTTP1)
	testing.expect_value(t, server_choose({.HTTP1, .HTTP2}, true, ""), Protocol.HTTP1)
	testing.expect_value(t, server_choose({.HTTP2}, true, ""), Protocol.HTTP2)
}

@(test)
server_accept_errors_follow_sabas_policy :: proc(t: ^testing.T) {
	failure :: proc(cause: net.Accept_Error) -> Error {
		return cause
	}
	testing.expect_value(t, server_accept_action(.Bad_Socket, true), Server_Accept_Action.Fatal)
	testing.expect_value(t, server_accept_action(failure(.Not_Listening), true), Server_Accept_Action.Fatal)
	testing.expect_value(t, server_accept_action(failure(.Invalid_Argument), true), Server_Accept_Action.Fatal)
	testing.expect_value(t, server_accept_action(failure(.Aborted), false), Server_Accept_Action.Retry)
	testing.expect_value(t, server_accept_action(failure(.Network_Unreachable), false), Server_Accept_Action.Retry)
	testing.expect_value(t, server_accept_action(failure(.Unsupported_Socket), false), Server_Accept_Action.Fatal)
	testing.expect_value(t, server_accept_action(failure(.Unsupported_Socket), true), Server_Accept_Action.Retry)
	testing.expect_value(t, server_accept_action(failure(.Insufficient_Resources), true), Server_Accept_Action.Backoff)
}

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
	testing.expect_value(t, request_method(r), HTTP_Method.POST)
	testing.expect_value(t, request_method_text(r), "POST")
	testing.expect_value(t, request_method(nil), HTTP_Method.Unknown)
	testing.expect_value(t, request_method(&Server_Request{}), HTTP_Method.Unknown)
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
	testing.expect_value(t, response_trailers(cast(^Server_Response)r, nil), .Unsupported_Operation)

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
	testing.expect_value(t, request_protocol(r), Protocol.HTTP2)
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
	testing.expect_value(t, request_protocol(r), Protocol.HTTP3)
	testing.expect_value(t, request_method(r), HTTP_Method.HEAD)
	testing.expect_value(t, request_path(r), "/h3")
}

@(test)
request_received_views_a_whole_request :: proc(t: ^testing.T) {
	none := request_received(nil, []u8{1})
	testing.expect(t, none.method_text == "" && none.path == "" && none.body == nil, "no request")

	body := []u8{'h', 'i'}
	h1 := H1_Request {
		method    = "M-SEARCH",
		path      = "/dav/a?depth=1&x=?",
		authority = "example.invalid",
		headers   = {{"Depth", "1"}},
	}
	record := Server_Request {
		_via = Server_H1{nil, &h1},
	}
	received := request_received(&record, body)
	testing.expect_value(t, received.method, HTTP_Method.Unknown)
	testing.expect_value(t, received.method_text, "M-SEARCH")
	testing.expect_value(t, received.path, "/dav/a")
	testing.expect_value(t, received.query, "depth=1&x=?")
	testing.expect_value(t, received.authority, "example.invalid")
	testing.expect(t, raw_data(received.headers) == raw_data(h1.headers) && len(received.headers) == 1)
	testing.expect(t, received.trailers == nil, "HTTP/1.1 has no trailers")
	testing.expect(t, raw_data(received.body) == raw_data(body) && len(received.body) == 2)

	h2 := H2_Request {
		method    = "POST",
		path      = "/submit",
		authority = "example.invalid",
		trailers  = {{"x-sum", "1"}},
	}
	record = {
		_via = Server_H2{nil, &h2},
	}
	received = request_received(&record, nil)
	testing.expect_value(t, received.method, HTTP_Method.POST)
	testing.expect_value(t, received.method_text, "POST")
	testing.expect_value(t, received.path, "/submit")
	testing.expect_value(t, received.query, "")
	testing.expect(t, raw_data(received.trailers) == raw_data(h2.trailers) && len(received.trailers) == 1)
	testing.expect(t, received.body == nil, "no body")

	h3 := H3_Request {
		method = "get",
		path   = "/?",
	}
	record = {
		_via = Server_H3{nil, &h3},
	}
	received = request_received(&record, nil)
	testing.expect_value(t, received.method, HTTP_Method.Unknown)
	testing.expect_value(t, received.method_text, "get")
	testing.expect_value(t, received.path, "/")
	testing.expect_value(t, received.query, "")
}

@(test)
server_response_deadline_outside_http2 :: proc(t: ^testing.T) {
	testing.expect_value(t, response_deadline(nil, {}), Error(.Not_Initialized))
	h1: H1_Request
	response := Server_Response {
		_request = {_via = Server_H1{nil, &h1}},
	}
	testing.expect_value(t, response_deadline(&response, {at = 1}), Error(.Not_Initialized))
	response._request._closed = true
	testing.expect_value(t, response_deadline(&response, {}), Error(.Handle_Closed))
	h3: H3_Request
	response = {
		_request = {_via = Server_H3{nil, &h3}},
	}
	testing.expect_value(t, response_deadline(&response, {at = 1}), nil)
}

Server_Test_Calls :: struct {
	calls:          int,
	closed, reset:  bool,
	x:              ^Exchange_Body,
}

server_test_handler :: proc(r: ^Server_Request, w: ^Server_Response, user: rawptr) -> Resume_Result {
	seen := cast(^Server_Test_Calls)user
	seen.calls += 1
	seen.closed, seen.reset = request_closed(r), request_reset(r)
	if seen.calls == 1 {
		r._exchange = seen.x
	}

	return .Done if request_closed(r) else .Waiting
}

@(test)
server_h1_adapter_reports_the_end_of_a_request :: proc(t: ^testing.T) {
	seen: Server_Test_Calls
	x: Exchange_Body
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

	seen.calls = 0
	x.state = .Producing
	_ = server_h1_handler(nil, &request, &conn)
	x.state = .Failed
	testing.expect_value(t, server_h1_handler(nil, &request, &conn), Resume_Result.Done)
	testing.expect(t, seen.closed && seen.reset, "a failed response resets")

	seen.calls = 0
	x.state = .Producing
	_ = server_h1_handler(nil, &request, &conn)
	server_h1_abandon(&conn)
	testing.expect(t, seen.calls == 2 && seen.closed && seen.reset, "the handler saw the reset")
	testing.expect(t, !conn.active, "released")
	server_h1_abandon(&conn)
	testing.expect_value(t, seen.calls, 2)
}

server_taking_back_handler :: proc(r: ^Server_Request, w: ^Server_Response, user: rawptr) -> Resume_Result {
	x := cast(^Exchange_Body)user
	if request_closed(r) {
		exchange_destroy(x)
		return .Done
	}
	assert(exchange_init(x, .GET) == nil)
	assert(exchange_respond(x, {status = .OK, content_length = 0}) == nil)
	assert(response_send(w, x) == nil)
	assert(exchange_cancel(x))

	return .Waiting
}

@(test)
server_h1_lets_go_of_an_exchange_its_handler_took_back :: proc(t: ^testing.T) {
	c := new(H1_Server)
	defer free(c)
	h1_test_arena(c)
	defer h1_server_free(c)
	stream: Stream
	c._stream, c._self = &stream, c
	c._out = make([]u8, http_api.MAX_HEADER_SIZE)
	defer delete(c._out)
	c._phase, c._body_done = .Request, true
	c._request = {method = "GET", version = "HTTP/1.1"}
	x: Exchange_Body
	s := Server{ _handler = server_taking_back_handler, _user = &x }
	conn := Server_Connection{ server = &s }

	testing.expect_value(t, server_h1_handler(c, &c._request, &conn), Resume_Result.Waiting)
	testing.expect(t, c._exchange == &x && c._out_used > 0, "the head waits for the socket")
	testing.expect_value(t, server_h1_handler(c, &c._request, &conn), Resume_Result.Done)
	testing.expect(t, c._exchange == nil && c._store == nil, "the connection still uses the exchange")
	testing.expect_value(t, c._tally.blocks, 1)
	testing.expect_value(t, c._out_used, 0)
}

@(test)
response_bytes_refuses_an_answered_or_closed_request :: proc(t: ^testing.T) {
	testing.expect_value(t, response_bytes(nil, .OK, nil), .Not_Initialized)
	testing.expect_value(t, response_text(nil, .OK, ""), .Not_Initialized)
	testing.expect_value(t, response_trailers(nil, nil), .Not_Initialized)
	body: Exchange_Body
	testing.expect_value(t, response_send(nil, &body), .Not_Initialized)
	testing.expect_value(t, response_exchange_init(nil, &body), .Not_Initialized)
	record: Server_Request
	w := cast(^Server_Response)&record
	testing.expect_value(t, response_send(w, nil), General_Error.Invalid_Config)
	testing.expect_value(t, response_exchange_init(w, nil), General_Error.Invalid_Config)
	testing.expect_value(t, response_bytes(w, .OK, nil), .Not_Initialized)

	h2 := H2_Request{}
	record = {
		_via      = Server_H2{nil, &h2},
		_answered = true,
	}
	testing.expect_value(t, response_bytes(w, .OK, nil), .Wrong_Phase)
	h1 := H1_Request{}
	x: Exchange_Body
	record = {
		_via      = Server_H1{nil, &h1},
		_exchange = &x,
	}
	testing.expect_value(t, response_bytes(w, .OK, nil), .Wrong_Phase)

	h2.closed = true
	record = {
		_via = Server_H2{nil, &h2},
	}
	testing.expect_value(t, response_text(w, .OK, "late"), .Handle_Closed)
	testing.expect(t, !record._answered && !record._inline, "nothing was kept")
}

Server_Counted_Calls :: struct {
	calls:  int,
	result: Resume_Result,
}

server_counting_handler :: proc(r: ^Server_Request, w: ^Server_Response, user: rawptr) -> Resume_Result {
	seen := cast(^Server_Counted_Calls)user
	seen.calls += 1

	return seen.result
}

@(test)
server_does_not_call_the_handler_of_a_finished_request :: proc(t: ^testing.T) {
	seen := Server_Counted_Calls {
		result = .Done,
	}
	s := Server {
		_handler = server_counting_handler,
		_user    = &seen,
	}
	h2 := H2_Request{}
	record := Server_Request {
		_via      = Server_H2{nil, &h2},
		_finished = true,
	}
	testing.expect_value(t, server_call(&s, &record), Resume_Result.Waiting)
	h2.closed = true
	testing.expect_value(t, server_call(&s, &record), Resume_Result.Done)
	testing.expect_value(t, seen.calls, 0)

	h2 = {}
	record = {
		_via = Server_H2{nil, &h2},
	}
	testing.expect_value(t, server_call(&s, &record), Resume_Result.Done)
	testing.expect(t, !record._finished && seen.calls == 1, "an abandon")
}

@(test)
server_h1_requests_end_with_their_exchange_or_their_connection :: proc(t: ^testing.T) {
	seen := Server_Counted_Calls {
		result = .Waiting,
	}
	s := Server {
		_handler = server_counting_handler,
		_user    = &seen,
	}
	x: Exchange_Body
	conn := Server_Connection {
		server = &s,
	}
	request := H1_Request {
		method = "GET",
	}
	x.state = .Producing
	testing.expect_value(t, server_h1_handler(nil, &request, &conn), Resume_Result.Waiting)
	conn.request._exchange = &x
	testing.expect(t, conn.active && !conn.request._closed, "held")
	x.state = .Complete
	seen.result = .Done
	testing.expect_value(t, server_h1_handler(nil, &request, &conn), Resume_Result.Done)
	testing.expect(t, !conn.active && seen.calls == 2, "the handler saw the end of its answer")

	seen = {
		result = .Waiting,
	}
	testing.expect_value(t, server_h1_handler(nil, &request, &conn), Resume_Result.Waiting)
	server_h1_abandon(&conn)
	testing.expect(t, !conn.active && seen.calls == 2, "released when the connection ended")
}

@(test)
server_no_continue_reaches_every_protocol :: proc(t: ^testing.T) {
	resolved, valid := server_config_resolve(nil, {no_continue = true})
	testing.expect(t, valid, "valid")
	testing.expect(t, resolved.http1.no_continue, "HTTP/1.1 sends no 100")
	testing.expect(t, resolved.http2.no_continue, "HTTP/2 sends no 100")
	testing.expect(t, resolved.http3.no_continue, "HTTP/3 sends no 100")
	resolved, _ = server_config_resolve(nil, {})
	testing.expect(t, !resolved.http1.no_continue && !resolved.http2.no_continue && !resolved.http3.no_continue, "off by default")
	resolved, _ = server_config_resolve(nil, {http2 = {no_continue = true}})
	testing.expect(t, resolved.http2.no_continue, "a protocol's own setting stays")
	testing.expect(t, !resolved.http1.no_continue && !resolved.http3.no_continue, "and reaches no other protocol")
}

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
	testing.expect_value(t, ws_accept(nil, nil, {}, &session, {}), General_Error.Invalid_Config)
	testing.expect_value(
		t,
		ws_accept(&record, cast(^Server_Response)&other, {}, &session, {}),
		General_Error.Invalid_Config,
	)
	h2 := H2_Request {
		closed = true,
	}
	record = {
		_via = Server_H2{nil, &h2},
	}
	config := WS_Session_Config {
		events = {on_message = ws_unit_on_message},
	}
	testing.expect_value(t, ws_accept(&record, cast(^Server_Response)&record, {}, &session, config), .Handle_Closed)
}

ws_unit_on_message :: proc(session: ^WS_Session, message: ^WS_Message, user: rawptr) {}

@(test)
ws_accept_refuses_a_config_without_on_message :: proc(t: ^testing.T) {
	session: WS_Session
	h2 := H2_Request {
		closed = true,
	}
	record := Server_Request {
		_via = Server_H2{nil, &h2},
	}
	response := cast(^Server_Response)&record
	testing.expect_value(t, ws_accept(&record, response, {}, &session, {}), General_Error.Invalid_Config)
	config := WS_Session_Config {
		events = {on_message = ws_unit_on_message},
	}
	testing.expect_value(t, ws_accept(&record, response, {}, &session, config), .Handle_Closed)
}

@(test)
request_failure_says_why_it_was_reset :: proc(t: ^testing.T) {
	testing.expect_value(t, request_failure(nil), Error{})
	conn := H1_Server{}
	request := H1_Request{}
	record := Server_Request {
		_via = Server_H1{&conn, &request},
	}
	testing.expect_value(t, request_failure(&record), Error{})
	record._closed = true
	testing.expect_value(t, request_failure(&record), Error{})
	_, read := request_body_read(&record, nil)
	testing.expect_value(t, read, .Handle_Closed)
	record._reset = true
	record._reason = .EOF
	testing.expect_value(t, request_failure(&record), .EOF)
	_, read = request_body_read(&record, nil)
	testing.expect_value(t, read, .EOF)

	s: Server
	testing.expect_value(t, server_failure(&s), nil)
}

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
	testing.expect(t, init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 4}) == nil)
	testing.expect(t, start(&p.r) == nil)
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^Wait_Probe)data
			p.check(p)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^Wait_Probe)data).done)},
	}
	testing.expect(t, spawn(&p.r, &p.task) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 5 * time.Second), "the check ran")
	testing.expect(t, wait_idle(&p.r) == nil)
	shutdown(&p.r)
	testing.expect(t, join(&p.r) == nil)
	testing.expect(t, destroy(&p.r) == nil)

	return p.yields, p.error, p.flag
}

failing_wait_stream :: proc(s: ^Stream) {
	s^ = {}
	s._self = s
	s._phase = .Closing
}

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
	testing.expect_value(t, error, .Not_Initialized)
}

server_test_handshake_admit :: proc(_: rawptr) -> QUIC_Handshake_Admission {
	return .Refused
}

@(test)
server_h3_handshakes_share_the_cap_and_the_memory_limit :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s._config.max_handshakes = 1
	s._handshakes = 1
	testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Deferred)
	testing.expect_value(t, s._handshakes, 1)

	s._handshakes = 0
	testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Admitted)
	testing.expect_value(t, s._handshakes, 1)
	server_h3_handshake_release(s)
	testing.expect_value(t, s._handshakes, 0)

	s._config.max_handshakes = -1
	s._handshakes = 7
	testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Admitted)
	testing.expect_value(t, s._handshakes, 7)
	server_h3_handshake_release(s)
	testing.expect_value(t, s._handshakes, 7)

	idle := new(Server_Connection)
	defer free(idle)
	idle.phase = .Serve_H1
	idle.h1._self = &idle.h1
	idle.h1._phase = .Head
	idle.protocol = .HTTP1
	idle.serving = true
	idle.idle = server_connection_idle(idle)
	s._connections = make([dynamic]^Server_Connection)
	defer delete(s._connections)
	append(&s._connections, idle)
	s._config.max_handshakes = 4
	s._handshakes = 0
	s._config.memory_limit = 10_000
	sync.atomic_store(&s._gauge.shards[0].bytes, i64(9_399))
	testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Admitted)
	server_h3_handshake_release(s)

	for used in ([]i64{9_400, 9_500, 9_800}) {
		sync.atomic_store(&s._gauge.shards[0].bytes, used)
		testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Refused)
		testing.expect_value(t, s._handshakes, 0)
		testing.expect(t, !sync.atomic_load(&idle.h1._shutdown), "an Initial closes nobody's connection")
	}

	sync.atomic_store(&s._gauge.shards[0].bytes, i64(9_499))
	testing.expect(t, server_load_admit(s), "a TCP client is let in where an Initial is refused")
	testing.expect(t, !sync.atomic_load(&idle.h1._shutdown), "and nobody is shed for it")
}

@(test)
server_holds_its_accepts_at_the_handshake_cap :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s._config.tls = Accept_TLS_Config{}
	s._config.max_handshakes = 2
	s._handshakes = 1
	testing.expect(t, server_handshake_room(s), "a slot is free")
	testing.expect(t, !s._held, "held under the cap")

	s._handshakes = 2
	testing.expect(t, !server_handshake_room(s), "room at the cap")
	testing.expect(t, s._held, "the accept task is held at the cap")
	conn := new(Server_Connection)
	defer free(conn)
	conn.server = s
	conn.handshake = true
	server_handshake_release(conn)
	testing.expect_value(t, s._handshakes, 1)
	testing.expect(t, !s._held, "a TCP slot given back ends the hold")

	s._handshakes = 2
	testing.expect(t, !server_handshake_room(s), "room at the cap again")
	server_h3_handshake_release(s)
	testing.expect_value(t, s._handshakes, 1)
	testing.expect(t, !s._held, "an HTTP/3 slot given back ends the hold")

	s._handshakes = 2
	s._config.max_handshakes = SERVER_HANDSHAKES_OFF
	testing.expect(t, server_handshake_room(s), "the cap off")
	s._config.max_handshakes = 2
	s._config.tls = nil
	testing.expect(t, server_handshake_room(s), "cleartext holds no slot")
}

@(test)
server_handshake_victim_takes_the_longest_waiting_silent_handshake :: proc(t: ^testing.T) {
	r := new(Runtime)
	defer free(r)
	testing.expect(t, init(r, {workers = 1, task_capacity = 16, io_capacity = 0}) == nil)
	defer destroy(r)
	s := new(Server)
	defer free(s)
	s._runtime = r
	s._connections = make([dynamic]^Server_Connection)
	defer delete(s._connections)
	now := time.Tick{_nsec = i64(100 * time.Second)}
	at :: proc(now: time.Tick, ago: time.Duration) -> time.Tick {
		return time.Tick{_nsec = now._nsec - i64(ago)}
	}
	conns := new([8]Server_Connection)
	defer free(conns)
	silent, oldest, greeted, established := &conns[0], &conns[1], &conns[2], &conns[3]
	young, edge, unrun, queued := &conns[4], &conns[5], &conns[6], &conns[7]
	silent^ = {handshake = true, waited = true, waited_since = at(now, 2 * time.Second)}
	oldest^ = {handshake = true, waited = true, waited_since = at(now, 5 * time.Second)}
	greeted^ = {handshake = true, hello = true, waited = true, waited_since = at(now, 9 * time.Second)}
	established^ = {waited = true, waited_since = at(now, 9 * time.Second)}
	young^ = {
		handshake    = true,
		waited       = true,
		waited_since = at(now, SERVER_HANDSHAKE_EVICT_QUIET - time.Millisecond),
	}
	edge^ = {handshake = true, waited = true, waited_since = at(now, SERVER_HANDSHAKE_EVICT_QUIET)}
	unrun^ = {handshake = true}
	queued^ = {handshake = true, waited = true, waited_since = at(now, 20 * time.Second)}
	for &conn in conns {
		conn.task.resume = proc(data: rawptr) -> Resume_Result {return .Done}
		testing.expect(t, register(r, &conn.task) == nil)
	}
	defer for &conn in conns {
		_ = unregister(r, &conn.task)
	}
	testing.expect(t, wake(r, &queued.task), "queued behind busy workers")

	testing.expect(t, server_handshake_victim(s, now) == nil, "no connection: no victim")
	append(&s._connections, greeted, established, young, unrun, queued)
	testing.expect(t, server_handshake_victim(s, now) == nil, "nothing eligible: no victim")
	append(&s._connections, silent)
	testing.expect(t, server_handshake_victim(s, now) == silent, "the one silent handshake past the window")
	append(&s._connections, oldest, edge)
	testing.expect(t, server_handshake_victim(s, now) == oldest, "the longest waiting silent handshake")
	oldest.handshake = false
	silent.handshake = false
	testing.expect(t, server_handshake_victim(s, now) == edge, "a handshake exactly at the window")
}

@(test)
server_handshake_release_counts_once :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s._handshakes = 2
	evicted := new(Server_Connection)
	defer free(evicted)
	evicted.server = s
	server_handshake_release(evicted)
	testing.expect_value(t, s._handshakes, 2)

	held := new(Server_Connection)
	defer free(held)
	held.server, held.handshake = s, true
	server_handshake_release(held)
	testing.expect_value(t, s._handshakes, 1)
	testing.expect(t, !held.handshake, "the slot was given back")
	server_handshake_release(held)
	testing.expect_value(t, s._handshakes, 1)
	server_handshake_release(nil)
	testing.expect_value(t, s._handshakes, 1)
}

server_test_handshake_limit :: proc(_: rawptr, timeout: time.Duration) -> time.Duration {
	return timeout
}

server_test_handshake_pressed :: proc(_: rawptr) -> bool {
	return false
}

@(test)
server_handshake_timeout_scales_with_the_table :: proc(t: ^testing.T) {
	FULL :: 10 * time.Second
	LEAST :: 2 * time.Second
	testing.expect_value(t, server_handshake_quiet(128), 64)
	testing.expect_value(t, server_handshake_quiet(1), 0)
	testing.expect_value(t, server_handshake_quiet(2), 1)
	testing.expect_value(t, server_handshake_quiet(3), 1)
	testing.expect_value(t, server_handshake_quiet(4), 2)
	testing.expect_value(t, server_handshake_quiet(max(int)), max(int) / 2)
	rows := [?]struct {
		held: int,
		want: time.Duration,
	}{
		{0, FULL},
		{64, FULL},
		{65, 9875 * time.Millisecond},
		{96, 6 * time.Second},
		{115, 3625 * time.Millisecond},
		{127, 2125 * time.Millisecond},
		{128, LEAST},
		{129, LEAST},
	}
	for row in rows {
		testing.expectf(
			t,
			server_handshake_timeout(FULL, LEAST, row.held, 128) == row.want,
			"held %d of 128: %v, want %v",
			row.held,
			server_handshake_timeout(FULL, LEAST, row.held, 128),
			row.want,
		)
	}

	testing.expect_value(t, server_handshake_timeout(FULL, FULL, 128, 128), FULL)
	testing.expect_value(t, server_handshake_timeout(FULL, 3 * FULL, 128, 128), FULL)
	testing.expect_value(t, server_handshake_timeout(FULL, LEAST, 0, 1), FULL)
	testing.expect_value(t, server_handshake_timeout(FULL, LEAST, 1, 1), LEAST)
	testing.expect_value(t, server_handshake_timeout(FULL, LEAST, 1, 2), FULL)
	testing.expect_value(t, server_handshake_timeout(FULL, LEAST, 2, 2), LEAST)
	testing.expect_value(t, server_handshake_timeout(FULL, LEAST, 3, 4), 6 * time.Second)
	testing.expect_value(t, server_handshake_timeout(30 * time.Second, LEAST, 96, 128), 16 * time.Second)
	testing.expect_value(t, server_handshake_timeout(LEAST + 5, LEAST, 100, 128), LEAST)
	testing.expect_value(
		t,
		server_handshake_timeout(max(time.Duration), LEAST, max(int) - 1, max(int)),
		LEAST + (max(time.Duration) - LEAST) / time.Duration(max(int) - max(int) / 2),
	)
}

Handshake_Table :: struct {
	r:     Runtime,
	s:     Server,
	conns: [12]Server_Connection,
	now:   time.Tick,
}

handshake_table_begin :: proc(t: ^testing.T, table: ^Handshake_Table, cap, held: int) -> bool {
	if !testing.expect(t, init(&table.r, {workers = 1, task_capacity = 16, io_capacity = 0}) == nil) {
		return false
	}

	table.now = time.Tick{_nsec = i64(1000 * time.Second)}
	table.s._runtime = &table.r
	table.s._config.tls = Accept_TLS_Config{}
	table.s._config.max_handshakes = cap
	table.s._config.min_handshake_timeout = SERVER_DEFAULT_MIN_HANDSHAKE_TIMEOUT
	table.s._handshakes = held
	table.s._connections = make([dynamic]^Server_Connection)
	for &conn in table.conns {
		conn.server = &table.s
		conn.task.resume = proc(data: rawptr) -> Resume_Result {return .Done}
		testing.expect(t, register(&table.r, &conn.task) == nil)
		append(&table.s._connections, &conn)
	}

	return true
}

handshake_table_end :: proc(table: ^Handshake_Table) {
	for &conn in table.conns {
		_ = unregister(&table.r, &conn.task)
	}

	delete(table.s._connections)
	destroy(&table.r)
}

handshake_table_stall :: proc(table: ^Handshake_Table, index: int, waited: time.Duration, before := time.Duration(0)) -> ^Server_Connection {
	conn := &table.conns[index]
	conn.handshake = true
	conn.hello = true
	conn.awaiting = true
	conn.awaiting_since = time.Tick{_nsec = table.now._nsec - i64(waited)}
	conn.awaited = before
	return conn
}

handshake_table_cut :: proc(table: ^Handshake_Table, conn: ^Server_Connection) -> bool {
	state, error := task_state(&table.r, &conn.task)
	return !conn.handshake && error == nil && state != .Waiting
}

@(test)
server_handshake_expire_cuts_a_handshake_whose_wait_reached_the_scaled_timeout :: proc(t: ^testing.T) {
	table := new(Handshake_Table)
	defer free(table)
	if !handshake_table_begin(t, table, 128, 128) {
		return
	}
	defer handshake_table_end(table)
	s := &table.s

	at_limit := handshake_table_stall(table, 0, 2 * time.Second)
	under := handshake_table_stall(table, 1, 2 * time.Second - 1)
	summed := handshake_table_stall(table, 2, 500 * time.Millisecond, 1500 * time.Millisecond)
	summed_under := handshake_table_stall(table, 3, 500 * time.Millisecond, 1500 * time.Millisecond - 1)
	silent := handshake_table_stall(table, 4, 3 * time.Second)
	silent.hello = false
	unrun := &table.conns[5]
	unrun.handshake = true
	on_server := &table.conns[6]
	on_server.handshake = true
	on_server.hello = true
	on_server.awaited = 9 * time.Second
	queued := handshake_table_stall(table, 7, 9 * time.Second)
	testing.expect(t, wake(&table.r, &queued.task), "woken: queued behind busy workers")
	established := handshake_table_stall(table, 8, 9 * time.Second)
	established.handshake = false

	testing.expect_value(t, server_handshake_expire(s, table.now), 3)
	testing.expect(t, handshake_table_cut(table, at_limit), "a wait of exactly T(128) = 2 s is cut")
	testing.expect(t, handshake_table_cut(table, summed), "waits on the client add up")
	testing.expect(t, handshake_table_cut(table, silent), "a handshake is cut whatever it sent")
	testing.expect(t, under.handshake, "a wait just under T(128) is kept")
	testing.expect(t, summed_under.handshake, "summed waits just under T(128) are kept")
	testing.expect(t, unrun.handshake, "a handshake that never waited is kept")
	testing.expect(t, on_server.handshake, "a handshake that waits on the server is kept")
	testing.expect(t, queued.handshake, "a woken handshake is kept")
	testing.expect_value(t, s._handshakes, 125)
	testing.expect_value(t, sync.atomic_load(&s._handshake_cuts), 3)
	s._self = s
	testing.expect_value(t, server_memory(s).handshake_cuts, 3)

	server_handshake_release(at_limit)
	testing.expect_value(t, s._handshakes, 125)
	server_handshake_release(under)
	testing.expect_value(t, s._handshakes, 124)
}

@(test)
server_handshake_expire_follows_the_occupancy :: proc(t: ^testing.T) {
	table := new(Handshake_Table)
	defer free(table)
	if !handshake_table_begin(t, table, 128, 96) {
		return
	}
	defer handshake_table_end(table)
	s := &table.s

	at_limit := handshake_table_stall(table, 0, 6 * time.Second)
	under := handshake_table_stall(table, 1, 6 * time.Second - 1)
	testing.expect_value(t, server_handshake_expire(s, table.now), 1)
	testing.expect(t, handshake_table_cut(table, at_limit), "a wait of exactly T(96) = 6 s is cut")
	testing.expect(t, under.handshake, "a wait just under T(96) is kept")
	testing.expect_value(t, s._handshakes, 95)

	s._handshakes = 64
	s._handshake_swept = {}
	old := handshake_table_stall(table, 2, 9 * time.Second)
	testing.expect_value(t, server_handshake_expire(s, table.now), 0)
	testing.expect(t, old.handshake, "at half the table every handshake keeps the full timeout")
	testing.expect(t, s._handshake_swept == {}, "a quiet table is not swept")

	s._handshakes = 65
	testing.expect_value(t, server_handshake_expire(s, table.now), 0)
	testing.expect(t, old.handshake, "9 s is under T(65) = 9.875 s")
	later := time.Tick{_nsec = table.now._nsec + i64(875 * time.Millisecond)}
	testing.expect_value(t, server_handshake_expire(s, later), 1)
	testing.expect(t, handshake_table_cut(table, old), "the same handshake reaches T(65) later")
}

@(test)
server_handshake_expire_sweeps_once_per_interval :: proc(t: ^testing.T) {
	table := new(Handshake_Table)
	defer free(table)
	if !handshake_table_begin(t, table, 128, 128) {
		return
	}
	defer handshake_table_end(table)
	s := &table.s

	testing.expect_value(t, server_handshake_expire(s, table.now), 0)
	testing.expect(t, s._handshake_swept == table.now, "the sweep was recorded")
	stalled := handshake_table_stall(table, 0, 5 * time.Second)
	soon := time.Tick{_nsec = table.now._nsec + i64(SERVER_HANDSHAKE_SWEEP) - 1}
	testing.expect_value(t, server_handshake_expire(s, soon), 0)
	testing.expect(t, stalled.handshake, "a second sweep inside the interval cuts nothing")
	due := time.Tick{_nsec = table.now._nsec + i64(SERVER_HANDSHAKE_SWEEP)}
	testing.expect_value(t, server_handshake_expire(s, due), 1)
	testing.expect(t, handshake_table_cut(table, stalled), "the next sweep cuts it")
}

@(test)
server_handshake_expire_is_off_without_scaling :: proc(t: ^testing.T) {
	table := new(Handshake_Table)
	defer free(table)
	if !handshake_table_begin(t, table, 128, 128) {
		return
	}
	defer handshake_table_end(table)
	s := &table.s
	stalled := handshake_table_stall(table, 0, 9 * time.Second)

	s._config.min_handshake_timeout = ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT
	testing.expect_value(t, server_handshake_expire(s, table.now), 0)
	testing.expect(t, stalled.handshake, "a minimum at the timeout: no scaling")
	s._config.tls = Accept_TLS_Config{handshake_timeout = time.Second}
	s._config.min_handshake_timeout = SERVER_DEFAULT_MIN_HANDSHAKE_TIMEOUT
	testing.expect_value(t, server_handshake_expire(s, table.now), 0)
	testing.expect(t, stalled.handshake, "a timeout under the minimum: no scaling")

	s._config.tls = Accept_TLS_Config{}
	s._config.max_handshakes = SERVER_HANDSHAKES_OFF
	stalled.awaiting_since = time.Tick{_nsec = rt.clock_tick()._nsec - i64(9 * time.Second)}
	testing.expect(t, server_handshake_room(s), "the cap off")
	testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Admitted)
	testing.expect(t, stalled.handshake, "the cap off: no sweep")
	testing.expect_value(t, s._handshakes, 128)
	testing.expect_value(t, sync.atomic_load(&s._handshake_cuts), 0)
}

@(test)
server_admissions_sweep_the_handshake_table :: proc(t: ^testing.T) {
	table := new(Handshake_Table)
	defer free(table)
	if !handshake_table_begin(t, table, 2, 2) {
		return
	}
	defer handshake_table_end(table)
	s := &table.s
	ago :: proc(waited: time.Duration) -> time.Tick {
		return time.Tick{_nsec = rt.clock_tick()._nsec - i64(waited)}
	}

	young := handshake_table_stall(table, 0, 0)
	young.awaiting_since = ago(time.Second)
	testing.expect(t, !server_handshake_room(s), "a full table of young handshakes holds the accept")
	testing.expect(t, s._held)
	testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Deferred)

	s._handshake_swept = {}
	first := handshake_table_stall(table, 1, 0)
	first.awaiting_since = ago(3 * time.Second)
	testing.expect(t, server_handshake_room(s), "the accept task finds room by cutting a stalled handshake")
	testing.expect(t, !s._held)
	testing.expect(t, handshake_table_cut(table, first))
	testing.expect_value(t, s._handshakes, 1)

	s._handshakes = 2
	s._held = true
	s._handshake_swept = {}
	second := handshake_table_stall(table, 2, 0)
	second.awaiting_since = ago(3 * time.Second)
	testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Admitted)
	testing.expect(t, handshake_table_cut(table, second))
	testing.expect_value(t, s._handshakes, 2)
	testing.expect(t, !s._held, "a cut made for an HTTP/3 Initial ends the accept task's hold")
	testing.expect(t, young.handshake, "the young handshake kept its slot throughout")
	testing.expect_value(t, sync.atomic_load(&s._handshake_cuts), 2)
}

@(test)
server_handshake_waits_charge_only_the_time_on_the_client :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	conn := new(Server_Connection)
	defer free(conn)
	conn.server = s
	tick :: proc(ms: i64) -> time.Tick {
		return time.Tick{_nsec = ms * i64(time.Millisecond)}
	}

	server_handshake_runs(conn, tick(50))
	testing.expect_value(t, conn.awaited, 0)
	server_handshake_waits(conn, false, tick(100))
	testing.expect(t, conn.waited && conn.waited_since == tick(100), "the first wait of a silent handshake")
	testing.expect(t, !conn.awaiting, "a wait on the server is not charged")
	server_handshake_runs(conn, tick(400))
	testing.expect_value(t, conn.awaited, 0)

	server_handshake_waits(conn, true, tick(500))
	testing.expect(t, conn.awaiting && conn.awaiting_since == tick(500))
	server_handshake_waits(conn, true, tick(600))
	testing.expect(t, conn.awaiting_since == tick(500), "a wait already charged keeps its start")
	testing.expect(t, conn.waited_since == tick(100), "the first wait keeps its start")
	server_handshake_runs(conn, tick(800))
	testing.expect(t, !conn.awaiting)
	testing.expect_value(t, conn.awaited, 300 * time.Millisecond)

	server_handshake_waits(conn, false, tick(900))
	server_handshake_runs(conn, tick(1900))
	testing.expect_value(t, conn.awaited, 300 * time.Millisecond)
	server_handshake_waits(conn, true, tick(2000))
	server_handshake_runs(conn, tick(2200))
	testing.expect_value(t, conn.awaited, 500 * time.Millisecond)

	greeted := new(Server_Connection)
	defer free(greeted)
	greeted.server = s
	greeted.hello = true
	server_handshake_waits(greeted, true, tick(100))
	testing.expect(t, !greeted.waited, "the silent rule's clock is for handshakes that sent no record")
	testing.expect(t, greeted.awaiting)
}

@(test)
server_handshake_awaits_its_client_once_it_parks :: proc(t: ^testing.T) {
	conn := new(Server_Connection)
	defer free(conn)
	testing.expect(t, !server_handshake_awaits_client(conn, .Waiting), "a connection without a TLS engine waits on no client")

	engine := new(tls_api.Server_Async_Conn)
	defer free(engine)
	engine._self, engine._phase = engine, .Handshaking
	tls := Stream_TLS{server = engine}
	conn.stream._tls = &tls
	testing.expect(t, !server_handshake_awaits_client(conn, .Waiting), "nothing is asked of the client yet")
	engine._rx.pending = true
	testing.expect(t, server_handshake_awaits_client(conn, .Waiting))
	testing.expect(t, !server_handshake_awaits_client(conn, .Yield), "a connection that goes on at once waits on no client")
}

@(test)
server_h3_handshakes_are_pressed_at_half_the_table_or_short_of_memory :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	halves := [][2]int{{1, 1}, {2, 1}, {3, 2}, {4, 2}, {127, 64}, {128, 64}, {max(int), 1 << 62}}

	for half in halves {
		s._config.max_handshakes = half[0]
		s._handshakes = half[1] - 1
		testing.expectf(t, !server_h3_handshake_pressed(s), "%d of %d held", s._handshakes, half[0])
		s._handshakes = half[1]
		testing.expectf(t, server_h3_handshake_pressed(s), "%d of %d held", s._handshakes, half[0])
	}

	s._config.max_handshakes = SERVER_HANDSHAKES_OFF
	testing.expect(t, !server_h3_handshake_pressed(s), "no table and no memory limit")
	s._config.memory_limit = 10_000
	sync.atomic_store(&s._gauge.shards[0].bytes, i64(9_099))
	testing.expect(t, !server_h3_handshake_pressed(s), "below 91% of the limit")
	sync.atomic_store(&s._gauge.shards[0].bytes, i64(9_100))
	testing.expect(t, server_h3_handshake_pressed(s), "at 91% of the limit")
	testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Admitted)
}

@(test)
server_h3_handshakes_leave_connections_the_memory_planned_for_them :: proc(t: ^testing.T) {
	WORKERS :: 2
	CONNECTIONS :: 64
	needs := memory_full_shape({.HTTP1, .HTTP2, .HTTP3}, WORKERS, CONNECTIONS, CONNECTIONS)
	limit := server_memory_required(needs)
	s := new(Server)
	defer free(s)
	s._config = {
		protocols       = needs.protocols,
		tls             = Accept_TLS_Config{},
		request_bytes   = needs.request_bytes,
		max_connections = CONNECTIONS,
		max_handshakes  = SERVER_HANDSHAKES_OFF,
		memory_limit    = limit,
		http3           = {max_connections = CONNECTIONS / WORKERS, listeners = WORKERS},
		allocator       = context.allocator,
	}
	s._plan = server_memory_plan(limit, needs)
	testing.expect(t, server_memory_begin(s, WORKERS) == nil)
	defer server_memory_end(s)

	planned := s._region.reserved_bytes
	pressed := limit / 100 * SERVER_LOAD_H3_RETRY - planned
	refused := limit / 100 * SERVER_LOAD_H3_STOP - planned
	line := limit / 100 * SERVER_LOAD_H3_RETRY
	testing.expect(t, server_accounted_bytes(s) + refused < line, "what is held stays under both lines")
	testing.expect_value(t, server_committed_bytes(s), planned)
	heap := &s._gauge.shards[0].bytes
	defer sync.atomic_sub(heap, refused)
	sync.atomic_add(heap, pressed - 1)
	testing.expect(t, !server_h3_handshake_pressed(s), "room left beside the plan")
	sync.atomic_add(heap, 1)
	testing.expect(t, server_h3_handshake_pressed(s), "the plan and the handshakes reach 91% of the limit")
	sync.atomic_add(heap, refused - pressed - 1)
	testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Admitted)
	sync.atomic_add(heap, 1)
	testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Refused)
	testing.expect(t, server_load_admit(s), "a TCP client still finds the memory planned for it")

	held := server_accounted_bytes(s)
	taken: [8]^Server_Connection

	for &connection in taken {
		error: budget.Error
		connection, error = server_connection_take(s)

		if !testing.expect_value(t, error, nil) {
			return
		}

		connection.server = s
	}

	testing.expect(t, server_accounted_bytes(s) > held, "connections hold memory")
	testing.expect_value(t, server_committed_bytes(s), planned + refused)

	for connection in taken {
		server_connection_give(s, connection)
	}

	testing.expect_value(t, server_committed_bytes(s), planned + refused)
}

@(test)
server_h3_handshake_limit_scales_the_listener_timeout :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s._config.max_handshakes = 128
	s._config.min_handshake_timeout = SERVER_DEFAULT_MIN_HANDSHAKE_TIMEOUT
	H3 :: 30 * time.Second
	s._handshakes = 64
	testing.expect_value(t, server_h3_handshake_limit(s, H3), H3)
	s._handshakes = 96
	testing.expect_value(t, server_h3_handshake_limit(s, H3), 16 * time.Second)
	s._handshakes = 128
	testing.expect_value(t, server_h3_handshake_limit(s, H3), 2 * time.Second)
	testing.expect_value(t, server_h3_handshake_limit(s, time.Second), time.Second)
	s._config.min_handshake_timeout = H3
	testing.expect_value(t, server_h3_handshake_limit(s, H3), H3)
	s._config.max_handshakes = SERVER_HANDSHAKES_OFF
	s._config.min_handshake_timeout = SERVER_DEFAULT_MIN_HANDSHAKE_TIMEOUT
	testing.expect_value(t, server_h3_handshake_limit(s, H3), H3)
}

GATE_OBSERVATION :: 50 * time.Millisecond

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
	signal_error: Error
	s._signal, signal_error = signal_create(&p.r, &p.task)
	testing.expect_value(t, signal_error, nil)

	testing.expect(t, any_thread_enter(&s._gate), "a live server lets a shutdown in")
	releaser := thread.create_and_start_with_poly_data(p, proc(p: ^Probe) {
		server_release(&p.s)
		sync.atomic_store(&p.released, true)
	})
	for start := time.tick_now(); !sync.atomic_load(&s._gate.closed) && time.tick_since(start) < 2 * time.Second; {
	}
	testing.expect(t, sync.atomic_load(&s._gate.closed), "release did not reach the gate")
	time.sleep(GATE_OBSERVATION)
	testing.expect(t, !sync.atomic_load(&p.released), "the release waited for the shutdown in progress")
	testing.expect(t, s._self != nil && s._signal != {}, "the server is intact while the gate is held")
	any_thread_leave(&s._gate)
	thread.join(releaser)
	thread.destroy(releaser)
	testing.expect(t, sync.atomic_load(&p.released), "the release finished once the shutdown left")
	testing.expect(t, s._self == nil && s._signal == {}, "the release zeroed the server")
	testing.expect(t, !any_thread_enter(&s._gate), "the gate stays closed after the release")
	server_shutdown(s, {})
	testing.expect(t, !sync.atomic_load(&s._shutdown), "a shutdown after the release did nothing")
}

@(test)
server_reports_read_nothing_once_what_they_read_ends :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s._self = s
	s._config.memory_limit = 1 << 20
	s._h3_stats = {receive_buffer_wanted = 4096, receive_buffer_granted = 2048}
	s._h3_on = true
	s._h3._self = &s._h3
	s._h3._live.refused_packets = 4
	live := s._h3_stats
	live.packets_unstored = 4
	testing.expect_value(t, server_h3_stats(s), live)
	testing.expect_value(t, server_memory(s).limit_bytes, 1 << 20)

	any_thread_close(&s._h3._gate)
	testing.expect_value(t, server_h3_stats(s), s._h3_stats)

	any_thread_close(&s._gate)
	testing.expect_value(t, server_h3_stats(s), H3_Server_Stats{})
	testing.expect_value(t, server_memory(s).limit_bytes, 0)
	testing.expect_value(t, server_h3_stats(nil), H3_Server_Stats{})
	testing.expect_value(t, server_memory(nil).limit_bytes, 0)
}

@(test)
server_drain_marks_the_server_stopping :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s._connections = make([dynamic]^Server_Connection)
	defer delete(s._connections)
	testing.expect(t, !server_stopping(s), "a serving server is not stopping")
	server_drain(s)
	testing.expect(t, server_stopping(s), "a drained server is stopping")
	testing.expect(t, !sync.atomic_load(&s._shutdown), "the drain is not a shutdown")
}

@(test)
server_ws_refuse_answers_only_what_it_sent :: proc(t: ^testing.T) {
	h2 := H2_Request {
		allocator = context.allocator,
	}
	record := Server_Request {
		_via = Server_H2{nil, &h2},
	}
	sent := server_ws_refuse(cast(^Server_Response)&record, {status = .Bad_Request})
	testing.expect(t, sent != nil, "h2_respond on no server refuses the answer")
	testing.expect_value(t, sent, Error(.Not_Initialized))
	testing.expect(t, !record._answered, "a refusal that was not sent is no answer")
}

@(test)
server_connection_holds_http2_only_when_chosen :: proc(t: ^testing.T) {
	conn := new(Server_Connection)
	defer free(conn)
	testing.expect_value(t, size_of(conn.h2), size_of(rawptr))
	conn.phase = .Serve_H1
	server_h2_release_records(conn)
	testing.expect(t, conn.h2 == nil)
	server_connection_shutdown(conn)
	conn.protocol, conn.serving = .HTTP2, true
	server_connection_shed(conn)
}

@(test)
server_connections_are_pressed_when_the_server_is_short_of_room :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	conn := new(Server_Connection)
	defer free(conn)
	conn.server = s
	s._connections = make([dynamic]^Server_Connection)
	defer delete(s._connections)

	for most in ([]int{1, 20, 32, 1000}) {
		s._max = most
		clear(&s._connections)

		for held in 0 ..= most {
			testing.expectf(t, server_connection_pressed(conn) == (100 * held >= 95 * most), "%d of %d connections", held, most)
			append(&s._connections, conn)
		}
	}

	clear(&s._connections)
	s._config.memory_limit = 10_000
	sync.atomic_store(&s._gauge.shards[0].bytes, i64(9_499))
	testing.expect(t, !server_connection_pressed(conn), "below 95% of the memory")
	sync.atomic_store(&s._gauge.shards[0].bytes, i64(9_500))
	testing.expect(t, server_connection_pressed(conn), "at 95% of the memory")
}

@(test)
server_shed_idle_sheds_a_batch_per_call :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	conns: [5]Server_Connection
	s._connections = make([dynamic]^Server_Connection)
	defer delete(s._connections)
	for &conn in conns {
		conn.phase = .Serve_H1
		conn.protocol = .HTTP1
		conn.serving = true
		conn.h1._self = &conn.h1
		conn.h1._phase = .Head
		conn.idle = server_connection_idle(&conn)
		append(&s._connections, &conn)
	}
	conns[0].idle = false
	shed_count :: proc(conns: []Server_Connection) -> int {
		n := 0
		for &conn in conns {
			n += 1 if server_connection_shedding(&conn) else 0
		}
		return n
	}
	testing.expect_value(t, server_shed_idle(s), SERVER_LOAD_SHED_BATCH)
	testing.expect_value(t, shed_count(conns[:]), SERVER_LOAD_SHED_BATCH)
	testing.expect(t, !server_connection_shedding(&conns[0]), "a busy connection is never shed")
	testing.expect_value(t, server_shed_idle(s), SERVER_LOAD_SHED_BATCH)
	testing.expect_value(t, shed_count(conns[:]), 2 * SERVER_LOAD_SHED_BATCH)
	testing.expect_value(t, server_shed_idle(s), 0)
}

server_inline_handler :: proc(
	r: ^Server_Request,
	w: ^Server_Response,
	user: rawptr,
) -> Resume_Result {
	(cast(^int)user)^ += 1
	r._answered, r._inline = true, true

	return .Done
}

@(test)
server_ends_a_request_answered_inline :: proc(t: ^testing.T) {
	calls := 0
	s := Server {
		_handler = server_inline_handler,
		_user    = &calls,
	}
	record := Server_Request {
		_via = Server_H1{},
	}
	testing.expect_value(t, server_call(&s, &record), Resume_Result.Done)
	testing.expect(t, !record._finished, "held after an inline answer")
	testing.expect(t, !request_closed(&record), "closed before the answer was written")
	testing.expect_value(t, calls, 1)
}

@(test)
server_h3_stats_outlive_the_listener :: proc(t: ^testing.T) {
	s: Server
	s._self = &s
	s._h3_stats = {receive_buffer_wanted = 1 << 20, receive_buffer_granted = 1 << 19}
	testing.expect_value(t, server_h3_stats(&s), s._h3_stats)
	testing.expect_value(t, server_h3_stats(nil), H3_Server_Stats{})
}

Tending_Task :: struct {
	task:             Task,
	previous_task:    ^Task,
	previous_runtime: ^Runtime,
}

tending_task_begin :: proc(t: ^testing.T, tending: ^Tending_Task, r: ^Runtime) {
	tending.task = {resume = proc(data: rawptr) -> Resume_Result { return .Waiting }}
	testing.expect(t, register(r, &tending.task) == nil)
	tending.previous_task, tending.previous_runtime = rt._current_task, rt._worker_runtime
	rt._current_task, rt._worker_runtime = &tending.task, r
	rt._worker_clock = {}
}

tending_task_end :: proc(tending: ^Tending_Task) {
	rt._current_task, rt._worker_runtime = tending.previous_task, tending.previous_runtime
	rt._worker_clock = {}
}

@(test)
server_records_tend_scans_once_per_period :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	s := new(Server)
	defer free(s)
	s._runtime = &r
	s._config.record_wait_timeout = time.Minute
	gauge: Load_Gauge
	region := tls_records_test_pool(t, &s._records, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&s._records)
	defer delete(s._connections)
	tending: Tending_Task
	tending_task_begin(t, &tending, &r)
	defer tending_task_end(&tending)

	testing.expect_value(t, server_records_tend(s), Resume_Result.Waiting)
	testing.expect_value(t, s._tend_last, time.Tick{})
	testing.expect(t, !tending.task.timer_active, "a turn of the tend armed with nobody waiting")

	waiter := budget.Block_Waiter{wake = proc(user: rawptr) -> bool { return true }}
	shard := &s._records.records.pools[0]
	blocks: [TLS_UNIT_RECORDS][^]u8
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	for &block in blocks {
		taken, error := budget.block_take(shard)
		testing.expect_value(t, error, nil)
		block = taken
	}
	testing.expect(t, budget.block_pool_wait(shard, &waiter, TLS_UNIT_RECORDS), "queued")
	testing.expect_value(t, server_records_tend(s), Resume_Result.Waiting)
	testing.expect(t, s._tend_last != {}, "a waiter, and no scan")
	testing.expect(t, tending.task.timer_active, "a waiter, and no turn of the tend ahead")
	for _ in 0 ..< 100 {
		last := s._tend_last
		testing.expect_value(t, server_records_tend(s), Resume_Result.Waiting)
		early := s._tend_last != last && time.tick_diff(last, s._tend_last) < SERVER_RECORD_TEND
		testing.expect(t, !early, "a scan before a period had passed since the last one")
	}
	s._tend_last = time.tick_add(s._tend_last, -SERVER_RECORD_TEND)
	due := s._tend_last
	testing.expect_value(t, server_records_tend(s), Resume_Result.Waiting)
	testing.expect(t, s._tend_last != due, "a period after the last scan, and no scan")
	budget.block_pool_wait_end(shard, &waiter)
	for block in blocks do budget.block_give(shard, block)

	conn: Server_Connection
	conn.server = s
	server_record_wait_begun(&conn, false)
	testing.expect_value(t, s._record_waits, 0)
	server_record_wait_begun(&conn, true)
	testing.expect_value(t, s._record_waits, 1)
}

@(test)
server_records_tend_cuts_an_overdue_waiter_but_not_a_woken_one :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 4, io_capacity = 4}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	s := new(Server)
	defer free(s)
	s._runtime = &r
	s._config.record_wait_timeout = time.Second
	gauge: Load_Gauge
	region := tls_records_test_pool(t, &s._records, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&s._records)
	defer delete(s._connections)
	tending: Tending_Task
	tending_task_begin(t, &tending, &r)
	defer tending_task_end(&tending)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	shard := &s._records.records.pools[0]
	blocks: [TLS_UNIT_RECORDS][^]u8
	for &block in blocks {
		taken, error := budget.block_take(shard)
		testing.expect_value(t, error, nil)
		block = taken
	}

	conns: [2]Server_Connection
	for &conn in conns {
		conn.server = s
		conn.task = {resume = proc(data: rawptr) -> Resume_Result { return .Waiting }}
		testing.expect(t, spawn(&r, &conn.task) == nil)
		source := &conn._records
		source^ = {pool = &s._records, runtime = &r, task = &conn.task, worker = 1, wait_pool = shard}
		source.waiter = {wake = tls_record_source_wake, user = source, class = 1}
		testing.expect(t, budget.block_pool_wait(shard, &source.waiter, TLS_UNIT_RECORDS, ordered = true), "queued")
		source.wait_since = i64(rt.clock_tick()._nsec) - i64(2 * time.Second)
		append(&s._connections, &conn)
	}

	testing.expect_value(t, budget.block_pool_wake(shard, 1), 1)
	testing.expect(t, conns[0]._records.waiter.woken, "the first waiter woken")
	testing.expect_value(t, server_records_tend(s), Resume_Result.Waiting)
	testing.expect(t, !cancelled(&conns[0].task), "the woken waiter cut while its unit is handed to it")
	testing.expect(t, cancelled(&conns[1].task), "the queued waiter kept past record_wait_timeout")
	testing.expect_value(t, s._record_wait_cuts, 1)
	for &conn in conns {
		tls_record_wait_end(&conn._records)
		testing.expect(t, !conn._records.wait_woken && conn._records.wait_since == 0, "the wait ended")
	}
	for block in blocks do budget.block_give(shard, block)
}

Record_Wait_Line :: struct {
	r:       Runtime,
	s:       Server,
	gauge:   Load_Gauge,
	region:  []u8,
	worker:  u32,
	blocks:  [TLS_UNIT_RECORDS][^]u8,
	tasks:   [2]Task,
	sources: [2]TLS_Record_Source,
	regular: Server_Connection,
}

record_wait_line_begin :: proc(t: ^testing.T, line: ^Record_Wait_Line, classes: [2]u8) {
	testing.expect(t, init(&line.r, {workers = 1, task_capacity = 4, io_capacity = 4}) == nil)
	s := &line.s
	s._runtime = &line.r
	s._config.record_wait_shed = 2
	line.region = tls_records_test_pool(t, &s._records, &line.gauge, TLS_UNIT_RECORDS, 1)
	line.worker = rt._worker_number
	rt._worker_number = 1
	shard := &s._records.records.pools[0]
	for &block in line.blocks {
		taken, error := budget.block_take(shard)
		testing.expect_value(t, error, nil)
		block = taken
	}
	for &source, i in line.sources {
		line.tasks[i] = {resume = proc(data: rawptr) -> Resume_Result { return .Waiting }}
		testing.expect(t, register(&line.r, &line.tasks[i]) == nil)
		source = {runtime = &line.r, task = &line.tasks[i], worker = 1}
		source.waiter = {wake = proc(user: rawptr) -> bool { return true }, user = &source, class = classes[i]}
		testing.expect(t, budget.block_pool_wait(shard, &source.waiter, TLS_UNIT_RECORDS, ordered = true), "queued")
	}
	line.regular.server = s
	line.regular._records.established, line.regular._records.worker = true, 1
}

record_wait_line_end :: proc(t: ^testing.T, line: ^Record_Wait_Line) {
	shard := &line.s._records.records.pools[0]
	for &source in line.sources do budget.block_pool_wait_end(shard, &source.waiter)
	for block in line.blocks do budget.block_give(shard, block)
	rt._worker_number = line.worker
	tls_record_pool_destroy(&line.s._records)
	pool_region_free(line.region)
	testing.expect(t, destroy(&line.r) == nil)
}

record_wait_line_queued :: proc(line: ^Record_Wait_Line) -> int {
	return sync.atomic_load(&line.s._records.records.overflow.waiting)
}

@(test)
server_record_wait_admit_sheds_the_newest_new_waiter :: proc(t: ^testing.T) {
	line := new(Record_Wait_Line)
	defer free(line)
	record_wait_line_begin(t, line, {1, 1})
	defer record_wait_line_end(t, line)
	s, tasks := &line.s, &line.tasks

	newcomer: Server_Connection
	newcomer.server = s
	testing.expect(t, !server_record_wait_admit(&newcomer), "a new connection queued past the line")
	testing.expect(t, !cancelled(&tasks[0]) && !cancelled(&tasks[1]), "a queued waiter cut for a newcomer")
	testing.expect(t, server_record_wait_admit(&line.regular), "an established connection shed while new ones queue")
	testing.expect(t, cancelled(&tasks[1]), "the newest new waiter kept its place")
	testing.expect(t, !cancelled(&tasks[0]), "the older new waiter cut")
	testing.expect_value(t, s._record_wait_sheds, 2)
}

@(test)
server_record_wait_admit_takes_the_shed_waiter_out_of_the_queue :: proc(t: ^testing.T) {
	line := new(Record_Wait_Line)
	defer free(line)
	record_wait_line_begin(t, line, {1, 1})
	defer record_wait_line_end(t, line)
	s, tasks := &line.s, &line.tasks

	testing.expect(t, server_record_wait_admit(&line.regular), "an established connection shed while new ones queue")
	testing.expect(t, cancelled(&tasks[1]), "the newest new waiter kept its place")
	testing.expect(t, !line.sources[1].waiter.queued, "the shed waiter queued until its task runs")
	testing.expect_value(t, record_wait_line_queued(line), 1)
	for arrival in 1 ..< 4 {
		admitted := server_record_wait_admit(&line.regular)
		testing.expectf(t, admitted, "established arrival %d shed while its worker held the shed waiter", arrival)
	}
	testing.expect(t, !cancelled(&tasks[0]), "a new waiter shed with the queue under the line")
	testing.expect_value(t, record_wait_line_queued(line), 1)
	testing.expect_value(t, s._record_wait_sheds, 1)
}

@(test)
server_record_wait_admit_sheds_a_new_waiter_that_was_cut_and_has_not_run :: proc(t: ^testing.T) {
	line := new(Record_Wait_Line)
	defer free(line)
	record_wait_line_begin(t, line, {1, 1})
	defer record_wait_line_end(t, line)

	for &task in line.tasks do testing.expect(t, cancel(&line.r, &task) == nil)
	testing.expect_value(t, record_wait_line_queued(line), 2)
	testing.expect(t, server_record_wait_admit(&line.regular), "an established connection shed while new ones queue")
	testing.expect(t, !line.sources[1].waiter.queued, "the newest new waiter kept its place")
	testing.expect(t, line.sources[0].waiter.queued, "the older new waiter lost its place")
	testing.expect_value(t, record_wait_line_queued(line), 1)
}

Record_Wait_Ended_Task :: struct {
	in_done: sync.Sema,
	leave:   sync.Sema,
}

record_wait_ended_task_done :: proc(data: rawptr) {
	ended := cast(^Record_Wait_Ended_Task)data
	sync.post(&ended.in_done)
	sync.wait(&ended.leave)
}

@(test)
server_record_wait_admit_sheds_a_new_waiter_whose_task_has_ended :: proc(t: ^testing.T) {
	line := new(Record_Wait_Line)
	defer free(line)
	record_wait_line_begin(t, line, {1, 1})
	defer record_wait_line_end(t, line)
	s, tasks := &line.s, &line.tasks

	ended: Record_Wait_Ended_Task
	tasks[1].data = &ended
	tasks[1].resume = proc(data: rawptr) -> Resume_Result { return .Done }
	tasks[1].on_done = record_wait_ended_task_done
	testing.expect(t, start(&line.r) == nil)
	testing.expect(t, wake(&line.r, &tasks[1]), "the task of the newest waiter could not be woken")
	defer sync.post(&ended.leave)

	if !testing.expect(t, sync.sema_wait_with_timeout(&ended.in_done, 30 * time.Second), "the task never ended") {
		return
	}

	testing.expect(t, cancel(&line.r, &tasks[1]) == .Not_Registered, "a task in its on_done can be cancelled")
	testing.expect(t, line.sources[1].waiter.queued, "the wait of the ended task ended before its on_done did")
	testing.expect(t, server_record_wait_admit(&line.regular), "an established connection shed while new ones queue")
	testing.expect(t, !line.sources[1].waiter.queued, "the newest new waiter kept its place")
	testing.expect(t, !cancelled(&tasks[0]), "the older new waiter cut")
	testing.expect_value(t, record_wait_line_queued(line), 1)
	testing.expect_value(t, s._record_wait_sheds, 1)
}

@(test)
server_record_wait_admit_sheds_an_established_connection_when_no_new_one_queues :: proc(t: ^testing.T) {
	line := new(Record_Wait_Line)
	defer free(line)
	record_wait_line_begin(t, line, {0, 0})
	defer record_wait_line_end(t, line)

	testing.expect(t, !server_record_wait_admit(&line.regular), "an established connection queued past the line")
	testing.expect(t, !cancelled(&line.tasks[0]) && !cancelled(&line.tasks[1]), "an established waiter cut")
	testing.expect_value(t, record_wait_line_queued(line), 2)
	testing.expect_value(t, line.s._record_wait_sheds, 1)
}

Slow_Poll :: struct {
	driver: rt.Driver,
	delay:  time.Duration,
}

slow_poll_once :: proc(data: rawptr, block: bool) {
	slow := cast(^Slow_Poll)data
	delay := slow.delay
	slow.delay = 0
	time.sleep(delay)
	slow.driver.poll(slow.driver.data, block)
}

@(test)
server_records_tend_runs_again_when_its_next_turn_passed_while_the_worker_polled :: proc(t: ^testing.T) {
	line := new(Record_Wait_Line)
	defer free(line)
	record_wait_line_begin(t, line, {1, 1})
	defer record_wait_line_end(t, line)
	tending: Tending_Task
	tending_task_begin(t, &tending, &line.r)
	defer tending_task_end(&tending)

	worker := &line.r.scheduler.workers[0]
	slow := Slow_Poll{driver = worker.driver, delay = 2 * SERVER_RECORD_TEND}
	worker.driver = {data = &slow, poll = slow_poll_once, interrupt = slow.driver.interrupt}
	defer worker.driver = slow.driver
	previous_polling, previous_polled := rt._worker_polling, rt._worker_polled
	rt._worker_polling, rt._worker_polled = worker, {}
	defer rt._worker_polling, rt._worker_polled = previous_polling, previous_polled

	result := server_records_tend(&line.s)
	testing.expect_value(t, slow.delay, time.Duration(0))
	testing.expect(t, !tending.task.timer_active, "a turn of the tend armed for a time that had passed")
	testing.expect_value(t, result, Resume_Result.Yield)
}

@(test)
server_record_evict_floor_rises_with_contention :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s._config.record_min_rate = 500
	s._config.record_wait_shed = SERVER_RECORD_WAIT_SHED
	s._records.records.count = 10 * TLS_UNIT_RECORDS
	testing.expect_value(t, server_record_evict_floor(s, 0), 500.0)
	testing.expect_value(t, server_record_evict_floor(s, 10), 1000.0)
	testing.expect_value(t, server_record_evict_floor(s, 20), 1500.0)
	testing.expect_value(t, server_record_evict_floor(s, 1000), 1500.0)
	testing.expect(t, 1024 > server_record_evict_floor(s, 0), "1 KB/s cut with no queue")
	testing.expect(t, 1024 < server_record_evict_floor(s, 20), "1 KB/s kept with the queue at the line")
	testing.expect(t, 2048 > server_record_evict_floor(s, 1000), "2 KB/s cut under any queue")
}

@(test)
server_connection_renews_its_record_time_once_it_holds_nothing :: proc(t: ^testing.T) {
	conn := new(Server_Connection)
	defer free(conn)
	conn.unit_credit = 7
	conn._records.unit_size = 1
	server_connection_parked(conn, .Waiting)
	testing.expect_value(t, conn.unit_credit, 7)
	testing.expect_value(t, conn.unit_records, 1)
	conn._records.unit_size = 0
	server_connection_parked(conn, .Waiting)
	testing.expect_value(t, conn.unit_credit, i64(SERVER_RECORD_EVICT_QUIET))
	testing.expect_value(t, conn.unit_records, 0)
	testing.expect_value(t, conn.unit_until, 0)
}

@(test)
server_connection_whose_request_waits_is_neither_idle_nor_on_its_client :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	conn, h, server := new(Server_Connection), new(H2_Server), new(tls_api.Server_Async_Conn)
	defer {
		free(conn)
		free(h)
		free(server)
	}
	tls := Stream_TLS{server = server}
	conn.phase, conn.h2, h._self, conn.stream._tls = .Serve_H2, h, h, &tls
	records := tls_record_source_init(&conn._records, &pool, context.allocator)
	defer tls_record_source_end(&conn._records)
	conn._records.settles = true
	input := records.take(records.user, TLS_RECORD_BYTES)
	d := &h._driver
	d.ingress, d.ingress_len = input[:64], 14

	server_connection_parked(conn, .Waiting)
	testing.expect(t, server_connection_idle(conn), "a part of a frame is no request")
	testing.expect(t, server_connection_on_peer(conn), "its client owes the rest of the frame")
	testing.expect_value(t, conn._records.unit_size, TLS_UNIT_RECORDS)

	d.request_waits = true
	server_connection_parked(conn, .Waiting)
	testing.expect(t, !server_connection_idle(conn), "a connection with a request is shed as idle")
	testing.expect(t, !server_connection_on_peer(conn), "it is the server that has no memory")
	testing.expect_value(t, conn._records.unit_size, 1)

	records.give(records.user, input, TLS_RECORD_BYTES)
	d.ingress, d.ingress_len, d.request_waits = nil, 0, false
	server_connection_parked(conn, .Waiting)
	testing.expect_value(t, conn._records.unit_size, 0)
}

@(test)
server_record_credit_is_earned_by_progress_up_to_half_of_a_wait :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s._config.record_wait_timeout = 10 * time.Second
	second := i64(time.Second)
	testing.expect_value(t, server_record_credit(s, second, 0, 500), second)
	testing.expect_value(t, server_record_credit(s, second, 500, 500), 2 * second)
	testing.expect_value(t, server_record_credit(s, second, 500, 1000), second + second / 2)
	testing.expect_value(t, server_record_credit(s, -20 * second, 1000, 500), -18 * second)
	testing.expect_value(t, server_record_credit(s, second, 64 << 20, 500), 5 * second)
	s._config.record_wait_timeout = 100 * time.Millisecond
	testing.expect_value(t, server_record_credit(s, second, 64 << 20, 500), second)
}

@(test)
server_records_tend_closes_the_longest_stalled_until_enough_come_back :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 8, io_capacity = 8}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	s := new(Server)
	defer free(s)
	s._runtime = &r
	s._config.record_wait_timeout = time.Minute
	gauge: Load_Gauge
	region := tls_records_test_pool(t, &s._records, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&s._records)
	defer delete(s._connections)
	tending: Tending_Task
	tending_task_begin(t, &tending, &r)
	defer tending_task_end(&tending)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	shard := &s._records.records.pools[0]
	blocks: [TLS_UNIT_RECORDS][^]u8
	testing.expect(t, budget.block_take_all(shard, blocks[:]) == nil)
	waiter := budget.Block_Waiter{wake = proc(user: rawptr) -> bool { return true }}
	testing.expect(t, budget.block_pool_wait(shard, &waiter, TLS_UNIT_RECORDS), "queued")

	now := i64(rt.clock_tick()._nsec)
	second := i64(time.Second)
	Case :: struct {
		records: int,
		until:   i64,
		closed:  bool,
	}
	cases := [?]Case {
		{ 1, now - 3 * second, true },
		{ 1, now + 60 * second, false },
		{ 4, now - 5 * second, true },
		{ 6, now - second, false },
		{ 6, 0, false },
		{ 1, now - 2 * second, true },
	}
	conns: [len(cases)]Server_Connection
	for &conn, i in conns {
		conn.server = s
		conn.unit_records, conn.unit_until = cases[i].records, cases[i].until
		conn.task = {resume = proc(data: rawptr) -> Resume_Result { return .Waiting }}
		testing.expect(t, register(&r, &conn.task) == nil)
		append(&s._connections, &conn)
	}

	testing.expect_value(t, server_records_tend(s), Resume_Result.Waiting)
	for &conn, i in conns {
		testing.expectf(t, cancelled(&conn.task) == cases[i].closed, "connection %d: %v", i, cases[i])
	}
	testing.expect_value(t, s._record_evictions, 3)
	budget.block_pool_wait_end(shard, &waiter)
	budget.block_give_all(shard, blocks[:])
}

@(test)
server_address_count_takes_an_ipv6_prefix_as_one_address :: proc(t: ^testing.T) {
	first := net.IP6_Address{0x2001, 0xdb8, 1, 2, 0, 0, 0, 1}
	second := net.IP6_Address{0x2001, 0xdb8, 1, 2, 9, 9, 9, 9}
	elsewhere := net.IP6_Address{0x2001, 0xdb8, 1, 3, 0, 0, 0, 1}
	v4 := net.IP4_Address{10, 0, 0, 1}
	neighbour := net.IP4_Address{10, 0, 0, 2}
	mapped := net.IP6_Address{0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001}
	mapped_neighbour := net.IP6_Address{0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0002}
	conns := [4]Server_Connection{{peer = first}, {peer = second}, {peer = v4}, {peer = mapped}}
	s: Server
	s._connections = make([dynamic]^Server_Connection)
	defer delete(s._connections)

	for &conn in conns {
		append(&s._connections, &conn)
	}

	testing.expect_value(t, server_address_count(&s, first), 2)
	testing.expect_value(t, server_address_count(&s, second), 2)
	testing.expect_value(t, server_address_count(&s, elsewhere), 0)
	testing.expect_value(t, server_address_count(&s, v4), 1)
	testing.expect_value(t, server_address_count(&s, neighbour), 0)
	testing.expect_value(t, server_address_count(&s, mapped), 1)
	testing.expect_value(t, server_address_count(&s, mapped_neighbour), 0)
}
