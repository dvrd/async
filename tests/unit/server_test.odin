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
	record = {
		_via   = Server_H2{nil, &h2},
		_owned = true,
	}
	testing.expect_value(t, response_text(w, .OK, "again"), .Wrong_Phase)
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
	testing.expect(t, !record._owned && record._answer.state == .Uninitialized, "nothing was kept")
}

Server_Owned_Calls :: struct {
	calls: int,
	owned: bool,
}

server_owned_handler :: proc(r: ^Server_Request, w: ^Server_Response, user: rawptr) -> Resume_Result {
	seen := cast(^Server_Owned_Calls)user
	seen.calls += 1
	r._owned = seen.owned

	return .Done
}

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

	seen = {owned = true}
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
	sync.atomic_store(&s._gauge.shards[0].bytes, i64(9800))
	testing.expect_value(t, server_h3_handshake_admit(s), QUIC_Handshake_Admission.Refused)
	testing.expect_value(t, s._handshakes, 0)
	testing.expect(t, sync.atomic_load(&idle.h1._shutdown), "an idle connection was shed for the Initial")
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
server_ws_refuse_owns_only_what_it_sent :: proc(t: ^testing.T) {
	h2 := H2_Request {
		allocator = context.allocator,
	}
	record := Server_Request {
		_via = Server_H2{nil, &h2},
	}
	sent := server_ws_refuse(cast(^Server_Response)&record, {status = .Bad_Request})
	testing.expect(t, sent != nil, "h2_respond on no server refuses the answer")
	testing.expect_value(t, sent, Error(.Not_Initialized))
	testing.expect(t, !record._owned, "a refusal that was not sent is not owned")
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

	server_records_tend(s)
	testing.expect_value(t, s._tend_last, time.Tick{})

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
	server_records_tend(s)
	scanned := s._tend_last
	testing.expect(t, scanned != {}, "a waiter, and no scan")
	for _ in 0 ..< 100 do server_records_tend(s)
	testing.expect_value(t, s._tend_last, scanned)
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
	server_records_tend(s)
	testing.expect(t, !cancelled(&conns[0].task), "the woken waiter cut while its unit is handed to it")
	testing.expect(t, cancelled(&conns[1].task), "the queued waiter kept past record_wait_timeout")
	testing.expect_value(t, s._record_wait_cuts, 1)
	for &conn in conns {
		tls_record_wait_end(&conn._records)
		testing.expect(t, !conn._records.wait_woken && conn._records.wait_since == 0, "the wait ended")
	}
	for block in blocks do budget.block_give(shard, block)
}

@(test)
server_record_wait_admit_sheds_the_newest_new_waiter :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 4, io_capacity = 4}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	s := new(Server)
	defer free(s)
	s._runtime = &r
	s._config.record_wait_shed = 2
	gauge: Load_Gauge
	region := tls_records_test_pool(t, &s._records, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&s._records)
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
	defer for block in blocks do budget.block_give(shard, block)

	tasks: [2]Task
	sources: [2]TLS_Record_Source
	for &source, i in sources {
		tasks[i] = {resume = proc(data: rawptr) -> Resume_Result { return .Waiting }}
		testing.expect(t, spawn(&r, &tasks[i]) == nil)
		source = {runtime = &r, task = &tasks[i], worker = 1}
		source.waiter = {wake = proc(user: rawptr) -> bool { return true }, user = &source, class = 1}
		testing.expect(t, budget.block_pool_wait(shard, &source.waiter, TLS_UNIT_RECORDS, ordered = true), "queued")
	}
	defer for &source in sources do budget.block_pool_wait_end(shard, &source.waiter)

	newcomer, regular: Server_Connection
	newcomer.server, regular.server = s, s
	regular._records.established, regular._records.worker = true, 1
	testing.expect(t, !server_record_wait_admit(&newcomer), "a new connection queued past the line")
	testing.expect(t, !cancelled(&tasks[0]) && !cancelled(&tasks[1]), "a queued waiter cut for a newcomer")
	testing.expect(t, server_record_wait_admit(&regular), "an established connection shed while new ones queue")
	testing.expect(t, cancelled(&tasks[1]), "the newest new waiter kept its place")
	testing.expect(t, !cancelled(&tasks[0]), "the older new waiter cut")
	testing.expect_value(t, s._record_wait_sheds, 2)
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
