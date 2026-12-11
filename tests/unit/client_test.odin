package async

import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import http "http"
import http3 "http/v3"

// One rule for a request's connection-specific fields, applied at begin so
// the outcome does not depend on the protocol the connection ends up on
// (RFC 9113 section 8.2.2, RFC 9114 section 4.2): Host, Content-Length, a
// Connection of close or keep-alive members and Transfer-Encoding: chunked
// are taken out (close kept as the intent); Keep-Alive, Proxy-Connection,
// Upgrade, another Connection member or Transfer-Encoding, and TE other than
// trailers are .Invalid_Config with .Reserved_Header; TE: trailers, Expect
// and Trailer go through. Before, Host and TE were refused over HTTP/1.1 and
// dropped or sent over HTTP/2 and HTTP/3, and Keep-Alive went out raw over
// HTTP/1.1 and was refused over the other two, each at connection time.
@(test)
client_request_map_applies_one_rule_at_begin :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c._config.allocator = context.allocator
	for sample in ([]struct {
			header:  HTTP_Header,
			kept:    bool,
			refused: bool,
			close:   bool,
		} {
			{{"Host", "example.test"}, false, false, false},
			{{"content-length", "4"}, false, false, false},
			{{"Connection", "close"}, false, false, true},
			{{"Connection", "keep-alive, Close"}, false, false, true},
			{{"Connection", "keep-alive"}, false, false, false},
			{{"Connection", ""}, false, false, false},
			{{"Transfer-Encoding", "chunked"}, false, false, false},
			{{"TE", "trailers"}, true, false, false},
			{{"te", "Trailers"}, true, false, false},
			{{"Expect", "100-continue"}, true, false, false},
			{{"Trailer", "X-Checksum"}, true, false, false},
			{{"X-Token", "abc"}, true, false, false},
			{{"Keep-Alive", "timeout=5"}, false, true, false},
			{{"Proxy-Connection", "keep-alive"}, false, true, false},
			{{"Upgrade", "websocket"}, false, true, false},
			{{"Connection", "Upgrade"}, false, true, false},
			{{"Transfer-Encoding", "gzip, chunked"}, false, true, false},
			{{"TE", "gzip"}, false, true, false},
		}) {
		x := new(Client_Exchange)
		defer free(x)
		request := HTTP_Request {
			method  = .GET,
			url     = "http://example.test/",
			headers = {{"Accept", "*/*"}, sample.header},
		}
		x._request = &request
		error, reason := client_request_map(c, x, &request)
		defer client_request_unmap(x)
		if sample.refused {
			testing.expectf(t, error == General_Error.Invalid_Config && reason == HTTP_Error.Reserved_Header, "%v: %v %v", sample.header, error, reason)
			continue
		}
		testing.expectf(t, error == nil, "%v: %v", sample.header, error)
		testing.expectf(t, x._close == sample.close, "%v: close %v", sample.header, x._close)
		seen := false
		for header in x._request.headers {
			if header.name == sample.header.name {
				seen = true
			}
		}
		testing.expectf(t, seen == sample.kept, "%v: kept %v, want %v (%v)", sample.header, seen, sample.kept, x._request.headers)
		testing.expectf(t, len(x._request.headers) == (2 if sample.kept else 1), "%v: %v", sample.header, x._request.headers)
	}
}

// Defaults, and the pool HTTP/3 needs.
@(test)
client_config_fills_defaults :: proc(t: ^testing.T) {
	ids := []u16{1, 2, 3}
	resolved, valid := client_config_resolve({dial = {host = "127.0.0.1", port = 80, dns_ids = ids}})
	testing.expect(t, valid, "valid")
	testing.expect_value(t, resolved.protocols, bit_set[Protocol]{.HTTP1, .HTTP2})
	testing.expect_value(t, resolved.max_connections, CLIENT_DEFAULT_CONNECTIONS)
	testing.expect_value(t, resolved.max_queued, CLIENT_DEFAULT_MAX_QUEUED)
	testing.expect_value(t, resolved.dial_timeout, CLIENT_DEFAULT_DIAL_TIMEOUT)
	testing.expect(t, resolved.dial.dns_ids == nil, "dns_ids are ignored: each dial draws its own")
	testing.expect_value(t, resolved.body_idle_timeout, CLIENT_DEFAULT_BODY_IDLE_TIMEOUT)
	testing.expect_value(t, CLIENT_DEFAULT_BODY_IDLE_TIMEOUT, 30 * time.Second)

	// body_idle_timeout: CLIENT_BODY_IDLE_OFF is off, any other negative
	// value refused, a positive one kept.
	off, off_valid := client_config_resolve({dial = {host = "127.0.0.1", port = 80}, body_idle_timeout = CLIENT_BODY_IDLE_OFF})
	testing.expect(t, off_valid && off.body_idle_timeout == CLIENT_BODY_IDLE_OFF, "CLIENT_BODY_IDLE_OFF turns the bound off")
	kept, kept_valid := client_config_resolve({dial = {host = "127.0.0.1", port = 80}, body_idle_timeout = time.Second})
	testing.expect(t, kept_valid && kept.body_idle_timeout == time.Second, "a positive bound is kept")

	// A nested field the client sets itself is refused, never overwritten.
	alpn := []string{ALPN_H2}
	for config in ([]Client_Config {
			{dial = {host = "127.0.0.1", port = 80, deadline = {at = 5, epoch = 1}}},
			{dial = {host = "127.0.0.1", port = 443, tls = Dial_TLS{server_name = "a", next_protos = alpn}}},
			{dial = {host = "127.0.0.1", port = 80}, http1 = {deadline = {at = 5, epoch = 1}}},
			{dial = {host = "127.0.0.1", port = 80}, http1 = {body_idle_timeout = time.Second}},
			{dial = {host = "127.0.0.1", port = 80}, http2 = {body_idle_timeout = time.Second}},
			{dial = {host = "127.0.0.1", port = 80}, body_idle_timeout = -2 * time.Second},
			{dial = {host = "127.0.0.1", port = 80}, max_connection_duration = -time.Second},
			{dial = {host = "127.0.0.1", port = 80}, max_queued = -1},
		}) {
		_, refused := client_config_resolve(config)
		testing.expectf(t, !refused, "%v is refused", config)
	}

	_, valid = client_config_resolve({dial = {host = "127.0.0.1", port = 443}, protocols = {.HTTP3}})
	testing.expect(t, !valid, "HTTP/3 needs a pool")
	pool: H3_Pool
	_, valid = client_config_resolve({dial = {host = "127.0.0.1", port = 443}, protocols = {.HTTP3}, h3_pool = &pool})
	testing.expect(t, !valid, "HTTP/3 needs dial.tls: without it every https URL is refused")
	_, valid = client_config_resolve(
		{dial = {host = "127.0.0.1", port = 443, tls = Dial_TLS{}}, protocols = {.HTTP3}, h3_pool = &pool},
	)
	testing.expect(t, valid, "HTTP/3 with a pool and dial.tls")
	_, valid = client_config_resolve({dial = {port = 443}})
	testing.expect(t, !valid, "a host is required")
	_, valid = client_config_resolve({dial = {host = "127.0.0.1"}})
	testing.expect(t, !valid, "a port is required")
}

// The queue of requests waiting for a TCP connection holds max_queued: one
// more is over the bound. Requests on a connection or on HTTP/3 do not count.
@(test)
client_queue_is_bounded_by_max_queued :: proc(t: ^testing.T) {
	c: Client
	c._config.max_queued = 2
	xs: [4]Client_Exchange
	defer delete(c._exchanges)
	states := [?]Client_Exchange_State{.H2, .Queued, .H3, .Queued}
	for &x, i in xs {
		x._state = states[i]
		append(&c._exchanges, &x)
	}
	testing.expect(t, !client_queue_full(&c), "two wait, two may")
	extra := Client_Exchange {
		_state = .Queued,
	}
	append(&c._exchanges, &extra)
	testing.expect(t, client_queue_full(&c), "a third is over the bound")
	extra._state = .HTTP1
	testing.expect(t, !client_queue_full(&c), "once on a connection it no longer waits")
}

// Go's rule for sending a request once more (client_retry_allowed): an
// idempotent request on a reused HTTP/1.1 connection that failed by I/O or an
// early end before any response octet; any request HTTP/2 did not process;
// never one whose caller pushed body octets or trailers, nor twice.
@(test)
client_retry_follows_gos_rule :: proc(t: ^testing.T) {
	c: Client
	get := HTTP_Request {
		method = .GET,
	}
	post := HTTP_Request {
		method = .POST,
	}
	x := new(Client_Exchange)
	defer free(x)
	h1 :: proc(x: ^Client_Exchange, request: ^HTTP_Request) {
		x^ = {_state = .HTTP1, _request = request, _reused = true}
		x._h1._self = &x._h1
		x._h1._error = protocol_failed()
		x._h1._failure = .Unexpected_EOF
	}
	h1(x, &get)
	testing.expect(t, client_retry_allowed(&c, x), "a GET on a reused connection that ended before its head")
	x._h1._failure = .IO_Failed
	testing.expect(t, client_retry_allowed(&c, x), "a write or read error")
	for method in ([]HTTP_Method{.HEAD, .OPTIONS, .PUT, .DELETE}) {
		request := HTTP_Request {
			method = method,
		}
		h1(x, &request)
		testing.expectf(t, client_retry_allowed(&c, x), "%v is idempotent", method)
	}
	h1(x, &post)
	testing.expect(t, !client_retry_allowed(&c, x), "not a POST")
	h1(x, &get)
	x._reused = false
	testing.expect(t, !client_retry_allowed(&c, x), "not on a fresh connection")
	h1(x, &get)
	x._h1._response_started = true
	testing.expect(t, !client_retry_allowed(&c, x), "not once a response octet arrived")
	h1(x, &get)
	x._h1._failure = .Deadline_Failed
	testing.expect(t, !client_retry_allowed(&c, x), "not a timeout")
	h1(x, &get)
	x._written = 1
	testing.expect(t, !client_retry_allowed(&c, x), "not once body octets were pushed")
	h1(x, &get)
	x._trailers = true
	testing.expect(t, !client_retry_allowed(&c, x), "not with trailers")
	h1(x, &get)
	x._retried = true
	testing.expect(t, !client_retry_allowed(&c, x), "only once")
	h1(x, &get)
	x._cancelled = true
	testing.expect(t, !client_retry_allowed(&c, x), "not when cancelled")
	h1(x, &get)
	c._closing = true
	testing.expect(t, !client_retry_allowed(&c, x), "not once the client shuts down")
	c._closing = false

	x^ = {_state = .H2, _request = &post}
	x._h2._self = &x._h2
	x._h2._error = .Peer_Reset
	testing.expect(t, !client_retry_allowed(&c, x), "an HTTP/2 request the server processed")
	x._h2._failure.not_processed = true
	testing.expect(t, client_retry_allowed(&c, x), "any method HTTP/2 did not process")
	x._h2._started = true
	testing.expect(t, !client_retry_allowed(&c, x), "not once a head arrived")
	x._h2._started = false
	x._written = 3
	testing.expect(t, !client_retry_allowed(&c, x), "not once body octets were pushed")
}

// surf's rule: only a GET or HEAD without a body or trailers, nothing on the
// wire, not cancelled, within its deadline, and with TCP to fall back to.
@(test)
client_fallback_follows_surfs_rule :: proc(t: ^testing.T) {
	c := Client {
		_config = {protocols = {.HTTP1, .HTTP3}},
	}
	get := HTTP_Request {
		method = .GET,
	}
	post := HTTP_Request {
		method = .POST,
	}
	fresh :: proc(request: ^HTTP_Request) -> Client_Exchange {
		return {_request = request, _content_length = -1}
	}
	x := fresh(&get)
	testing.expect(t, client_fallback_allowed(&c, &x, false), "a GET that sent nothing")
	testing.expect(t, !client_fallback_allowed(&c, &x, true), "not once anything was on the wire")
	x._content_length = 0
	testing.expect(t, client_fallback_allowed(&c, &x, false), "a declared empty body")

	x = fresh(&post)
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not a POST")
	x = fresh(&get)
	x._content_length = 5
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not with a body")
	x = fresh(&get)
	x._written = 1
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not once body bytes were pushed")
	x = fresh(&get)
	x._trailers = true
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not with trailers")
	x = fresh(&get)
	x._cancelled = true
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not when cancelled")
	x = fresh(&get)
	x._fell_back = true
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "only once")
	x = fresh(&get)
	x._tcp_deadline = {at = 1, epoch = 7}
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not past the deadline")

	only := Client {
		_config = {protocols = {.HTTP3}},
	}
	x = fresh(&get)
	testing.expect(t, !client_fallback_allowed(&only, &x, false), "not without TCP")
	testing.expect(t, client_tcp(&c) && !client_tcp(&only), "TCP follows the protocols")

	plain := Client {
		_config = {protocols = {.HTTP2}},
	}
	testing.expect(t, client_prior_knowledge(&plain), "cleartext HTTP/2 alone is prior knowledge")
	plain._config.protocols = {.HTTP1, .HTTP2}
	testing.expect(t, !client_prior_knowledge(&plain), "not when HTTP/1.1 is offered too")
	plain._secure = true
	plain._config.protocols = {.HTTP2}
	testing.expect(t, !client_prior_knowledge(&plain), "TLS uses ALPN")
}

// HTTP/3 gets half of what remains of the request's deadline.
@(test)
client_h3_gets_half_the_deadline :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	now := deadline_after(&r, 0)
	half := client_h3_deadline(&r, deadline_after(&r, 10 * time.Second))
	left := time.Duration(half.at - now.at)
	testing.expectf(t, left > 4 * time.Second && left <= 5 * time.Second + 100 * time.Millisecond, "half: %v", left)
	none := client_h3_deadline(&r, {})
	left = time.Duration(none.at - now.at)
	testing.expectf(t, left >= CLIENT_H3_TIMEOUT - time.Second, "no deadline: %v", left)
}

// HTTP/3 keeps half of the request's deadline for TCP only while the request
// may go there (client_tcp_allowed): at its begin any request on a client
// that speaks TCP may, since none of it reached the wire; a request that
// cannot (no TCP in the protocols, a body the caller already pushed) gets the
// whole deadline, which then bounds its exchange as client_exchange_begin
// says. It used to get half in every case and failed with
// .Deadline_Exceeded at half the deadline its caller gave.
@(test)
client_h3_keeps_half_for_tcp_only_when_it_may_go_there :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	both := Client {
		_runtime = &r,
		_config  = {protocols = {.HTTP1, .HTTP3}},
	}
	only := Client {
		_runtime = &r,
		_config  = {protocols = {.HTTP3}},
	}
	get := HTTP_Request {
		method = .GET,
	}
	post := HTTP_Request {
		method = .POST,
	}
	now := deadline_after(&r, 0)
	deadline := deadline_after(&r, 10 * time.Second)
	halved :: proc(attempt, now: Deadline) -> bool {
		left := time.Duration(attempt.at - now.at)
		return left > 4 * time.Second && left <= 5 * time.Second + 100 * time.Millisecond
	}

	x := Client_Exchange {
		_request        = &get,
		_content_length = -1,
		_deadline       = deadline,
	}
	testing.expect(t, halved(client_h3_attempt_deadline(&both, &x), now), "a GET that may fall back")
	testing.expect(t, client_h3_attempt_deadline(&only, &x) == deadline, "a GET without TCP to go to")
	x = {
		_request        = &post,
		_content_length = 5,
		_deadline       = deadline,
	}
	testing.expect(t, halved(client_h3_attempt_deadline(&both, &x), now), "a POST none of which was sent")
	testing.expect(t, client_h3_attempt_deadline(&only, &x) == deadline, "a POST without TCP to go to")
	x._written = 1
	testing.expect(t, client_h3_attempt_deadline(&both, &x) == deadline, "a POST whose body was pushed")

	x = {
		_request        = &post,
		_content_length = 5,
	}
	none := time.Duration(client_h3_attempt_deadline(&only, &x).at - now.at)
	testing.expectf(t, none >= CLIENT_H3_TIMEOUT - time.Second, "no deadline: %v", none)
}

// A request without a deadline keeps the client's head_timeout over HTTP/1.1
// and HTTP/2, CLIENT_DEFAULT_TIMEOUT unless set, as HTTP/3 keeps its own; one
// with a deadline keeps it. A negative head_timeout is refused.
@(test)
client_tcp_gets_the_default_deadline :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	config := Client_Config {
		dial = {host = "127.0.0.1", port = 80},
	}
	settings, valid := client_config_resolve(config)
	testing.expect(t, valid)
	testing.expect_value(t, settings.head_timeout, CLIENT_DEFAULT_TIMEOUT)
	c := Client {
		_runtime = &r,
		_config  = settings,
	}
	now := deadline_after(&r, 0)
	none := client_tcp_deadline(&c, {})
	left := time.Duration(none.at - now.at)
	testing.expectf(t, left >= CLIENT_DEFAULT_TIMEOUT - time.Second && left <= CLIENT_DEFAULT_TIMEOUT + time.Second, "no deadline: %v", left)
	given := deadline_after(&r, 3 * time.Second)
	testing.expect_value(t, client_tcp_deadline(&c, given), given)
	testing.expect_value(t, CLIENT_H3_TIMEOUT, CLIENT_DEFAULT_TIMEOUT)
	testing.expect_value(t, CLIENT_DEFAULT_TIMEOUT, 30 * time.Second)

	config.head_timeout = 2 * time.Second
	c._config, valid = client_config_resolve(config)
	testing.expect(t, valid)
	now = deadline_after(&r, 0)
	left = time.Duration(client_tcp_deadline(&c, {}).at - now.at)
	testing.expectf(t, left >= time.Second && left <= 2 * time.Second + 100 * time.Millisecond, "head_timeout 2 s: %v", left)

	config.head_timeout = -time.Second
	_, valid = client_config_resolve(config)
	testing.expect(t, !valid, "a negative head_timeout is refused")
}

// A request without a deadline that HTTP/3 failed after its 30 s (a UDP path
// that drops everything) still falls back: head_timeout bounds the TCP
// attempt from the fallback, not from client_exchange_begin. A caller's
// deadline that passed still refuses it.
@(test)
client_falls_back_after_a_slow_h3_failure_without_a_deadline :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	settings, valid := client_config_resolve({dial = {host = "127.0.0.1", port = 443, tls = Dial_TLS{}}, protocols = {.HTTP1, .HTTP3}, h3_pool = cast(^H3_Pool)uintptr(1)})
	testing.expect(t, valid)
	c := Client {
		_runtime = &r,
		_config  = settings,
	}
	get := HTTP_Request {
		method = .GET,
	}
	passed := Deadline{at = 1, epoch = r.epoch}
	x := Client_Exchange {
		_request        = &get,
		_content_length = -1,
		_state          = .H3,
		_tcp_deadline   = passed,
		_head_bound     = true,
	}
	x._h3._error = .Deadline_Exceeded
	testing.expect(t, client_h3_fallback(&c, &x), "the request fell back to TCP")
	testing.expect_value(t, x._state, Client_Exchange_State.Queued)
	left := time.Duration(x._tcp_deadline.at - deadline_after(&r, 0).at)
	testing.expectf(t, left > CLIENT_DEFAULT_TIMEOUT - time.Second, "TCP gets head_timeout from the fallback: %v", left)

	given := Client_Exchange {
		_request        = &get,
		_content_length = -1,
		_state          = .H3,
		_deadline       = passed,
		_tcp_deadline   = passed,
	}
	given._h3._error = .Deadline_Exceeded
	testing.expect(t, !client_h3_fallback(&c, &given), "not past the caller's deadline")
	testing.expect_value(t, given._tcp_deadline, passed)
}

// client_cancel waits only when every connection still tearing down armed a
// wait: a .Yield from an HTTP/2 connection's teardown (h2_client_cancel
// returns stream_teardown's) arms none, and a .Waiting for it would stall the
// cancel for good.
@(test)
client_cancel_yields_while_any_teardown_can_progress :: proc(t: ^testing.T) {
	Case :: struct {
		results: []Resume_Result,
		want:    Resume_Result,
	}
	for c in ([]Case {
			{nil, .Done},
			{{.Done, .Done}, .Done},
			{{.Done, .Waiting}, .Waiting},
			{{.Yield}, .Yield},
			{{.Waiting, .Yield}, .Yield},
			{{.Yield, .Waiting, .Done}, .Yield},
		}) {
		result := Resume_Result.Done
		for r in c.results {
			result = client_cancel_combine(result, r)
		}
		testing.expectf(t, result == c.want, "%v: %v, want %v", c.results, result, c.want)
	}
}

// The client dials one connection until it knows the origin's protocol, none
// while an HTTP/2 connection is up, and never more than max_connections.
@(test)
client_dials_within_its_limits :: proc(t: ^testing.T) {
	c := Client {
		_config = {protocols = {.HTTP1, .HTTP2}, max_connections = 2},
	}
	get := HTTP_Request {
		method = .GET,
	}
	queued := [2]Client_Exchange{{_state = .Queued, _request = &get}, {_state = .Queued, _request = &get}}
	dialing := Client_Connection {
		state = .Dialing,
	}
	append(&c._exchanges, &queued[0], &queued[1])
	append(&c._conns, &dialing)
	defer delete(c._exchanges)
	defer delete(c._conns)

	testing.expect_value(t, client_dial_more(&c), nil)
	testing.expect_value(t, len(c._conns), 1)

	// An HTTP/2 connection that takes new streams (a draining one does not
	// hold the requests back: client_dials_past_a_goaway).
	dialing.state = .H2
	dialing.h2._driver.engine_ready = true
	testing.expect(t, h2_client_open_allowed(&dialing.h2))
	testing.expect_value(t, client_dial_more(&c), nil)
	testing.expect_value(t, len(c._conns), 1)

	busy := Client_Connection {
		state = .Busy,
	}
	dialing.state = .Busy
	c._known = true
	append(&c._conns, &busy)
	testing.expect_value(t, client_dial_more(&c), nil)
	testing.expect_value(t, len(c._conns), 2)
}

// A waiter cancelled while a dial it started is in flight leaves no counted
// place behind: client_dial_more counts the queued requests alone, so the one
// dial in flight serves the one request still waiting and nothing more is
// dialed for the cancelled one.
@(test)
client_dial_more_counts_only_live_waiters :: proc(t: ^testing.T) {
	c := Client {
		_config = {protocols = {.HTTP1}, max_connections = 4},
		_known  = true,
	}
	get := HTTP_Request {
		method = .GET,
	}
	waiters := [2]Client_Exchange{{_state = .Queued, _request = &get}, {_state = .Failed, _request = &get, _cancelled = true, _error = .Host_Cancelled}}
	dialing := Client_Connection {
		state = .Dialing,
	}
	append(&c._exchanges, &waiters[0], &waiters[1])
	append(&c._conns, &dialing)
	defer delete(c._exchanges)
	defer delete(c._conns)
	testing.expect_value(t, client_dial_more(&c), nil)
	testing.expect_value(t, len(c._conns), 1)
}

// A dial that failed while another connection may still take the waiting
// requests keeps them waiting but pauses the next dial, doubling with each
// failure in a row, so a refusing origin is not dialed in a loop. With only
// an HTTP/2 connection draining after a GOAWAY left, nothing can take them:
// they fail with the dial.
@(test)
client_backs_off_after_a_failed_dial :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	c := Client {
		_runtime = &r,
		_config  = {protocols = {.HTTP1, .HTTP2}, max_connections = 4},
		_known   = true,
	}
	get := HTTP_Request {
		method = .GET,
	}
	queued := Client_Exchange {
		_state   = .Queued,
		_request = &get,
	}
	failed := Client_Connection {
		state = .Quiesce,
	}
	busy := Client_Connection {
		state = .Busy,
	}
	append(&c._exchanges, &queued)
	append(&c._conns, &failed, &busy)
	defer delete(c._exchanges)
	defer delete(c._conns)

	now := deadline_after(&r, 0)
	client_dial_failed(&c, &failed, net.Dial_Error.Refused, nil)
	testing.expect_value(t, queued._state, Client_Exchange_State.Queued)
	first := time.Duration(c._dial_retry.at - now.at)
	testing.expectf(t, first >= CLIENT_DIAL_RETRY && first < CLIENT_DIAL_RETRY + time.Second, "the first pause: %v", first)
	testing.expect_value(t, client_dial_more(&c), nil)
	testing.expect_value(t, len(c._conns), 2)
	client_dial_failed(&c, &failed, net.Dial_Error.Refused, nil)
	second := time.Duration(c._dial_retry.at - now.at)
	testing.expectf(t, second >= 2 * CLIENT_DIAL_RETRY, "the pause doubles: %v", second)
	for _ in 0 ..< 10 {
		client_dial_failed(&c, &failed, net.Dial_Error.Refused, nil)
	}
	testing.expectf(t, time.Duration(c._dial_retry.at - now.at) < CLIENT_DIAL_RETRY_MAX + time.Second, "the pause is capped")

	// Only a draining HTTP/2 connection: the waiting request fails.
	busy.state = .H2
	busy.h2._driver.engine_ready = true
	busy.h2._goaway = true
	testing.expect(t, !h2_client_open_allowed(&busy.h2))
	client_dial_failed(&c, &failed, net.Dial_Error.Refused, nil)
	testing.expect_value(t, queued._state, Client_Exchange_State.Failed)
	testing.expect_value(t, queued._error, Error(net.Dial_Error.Refused))
}

// The client's only dial fails: every waiting request fails at once with the
// dial's error, as Go's Transport does, with no retry pause and no next dial.
// The caller owns the deadline, and the dial already tried every resolved
// address (D2-19, decided: fail fast).
@(test)
client_fails_fast_when_its_only_dial_fails :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	c := Client {
		_runtime = &r,
		_config  = {protocols = {.HTTP1, .HTTP2}, max_connections = 4},
	}
	get := HTTP_Request {
		method = .GET,
	}
	queued: [2]Client_Exchange
	for &x in queued {
		x = {
			_state   = .Queued,
			_request = &get,
		}
		append(&c._exchanges, &x)
	}
	failed := Client_Connection {
		state = .Quiesce,
	}
	append(&c._conns, &failed)
	defer delete(c._exchanges)
	defer delete(c._conns)

	client_dial_failed(&c, &failed, net.Dial_Error.Refused, nil)
	for &x in queued {
		testing.expect_value(t, x._state, Client_Exchange_State.Failed)
		testing.expect_value(t, x._error, Error(net.Dial_Error.Refused))
	}
	testing.expect_value(t, c._dial_retry, Deadline{})
	testing.expect(t, !client_waiting(&c), "nothing waits for another dial")
}

// A wait the HTTP/1.1 exchange cannot arm fails the exchange with the
// Stream's error, once: the client does not resume in a loop.
@(test)
client_h1_wait_fails_the_exchange_when_its_wait_fails :: proc(t: ^testing.T) {
	yields, error, _ := run_on_task(t, proc(p: ^Wait_Probe) {
		stream: Stream
		failing_wait_stream(&stream)
		c := new(Client)
		defer free(c)
		x := new(Client_Exchange)
		defer free(x)
		x._state = .HTTP1
		h1 := &x._h1
		h1._self = h1
		h1._stream = &stream
		h1._request_finished = true
		for _ in 0 ..< 8 {
			if client_h1_wait(c, x) == .Yield {
				p.yields += 1
			}
		}
		p.error = h1._error
	})
	testing.expectf(t, yields <= 1, "yielded %d times", yields)
	testing.expect_value(t, error, .Not_Initialized)
}

// client_exchange_destroy from a task that does not run the client is a
// programming error: it reaches wrong_task (a panic outside this test) and
// leaves the exchange alone. Before, it returned silently and the exchange
// stayed registered on the client.
@(test)
client_exchange_destroy_from_another_task_is_refused :: proc(t: ^testing.T) {
	wrong_task_observe_begin()
	_, _, kept := run_on_task(t, proc(p: ^Wait_Probe) {
		owner := new(Task)
		defer free(owner)
		c := new(Client)
		defer free(c)
		x := new(Client_Exchange)
		defer free(x)
		c._self = c
		c._task = owner
		x._self = x
		x._client = c
		client_exchange_destroy(x)
		p.flag = x._self == x
	})
	seen := wrong_task_observe_end()
	testing.expect_value(t, seen.calls, 1)
	testing.expect_value(t, seen.name, "client_exchange_destroy")
	testing.expect(t, kept, "the exchange was left alone")
}

Client_Refusal_Run :: struct {
	r:       ^Runtime,
	task:    Task,
	client:  Client,
	begun:   bool,
	request: HTTP_Request,
	x:       Client_Exchange,
	error:   Error,
	http:    Error,
	done:    sync.Sema,
}

// http_url_parse accepts ws:// and wss://, but they are not HTTP requests: the
// unified client refuses them with .Invalid_Config and an .Invalid_URL http
// kind, as it refuses any URL it cannot send.
@(test)
client_refuses_websocket_urls :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(&r) == nil)

	run := new(Client_Refusal_Run)
	defer free(run)
	run.r = &r
	run.task = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^Client_Refusal_Run)data
			c := &run.client
			if !run.begun {
				run.begun = true
				assert(client_begin(c, &run.task, {dial = {host = "127.0.0.1", port = 80}, protocols = {.HTTP1}}) == nil)
				for url in ([]string{"ws://127.0.0.1/", "wss://127.0.0.1/", "WS://127.0.0.1/"}) {
					run.request = {
						method = .GET,
						url    = url,
					}
					run.error = client_exchange_begin(c, &run.x, &run.request)
					run.http = client_exchange_failure(&run.x)
					if run.error != General_Error.Invalid_Config || run.http != .Invalid_URL {
						break
					}
					client_exchange_destroy(&run.x)
				}
				_ = client_shutdown(c, {})
			}

			return client_resume(c)
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return client_cancel(&(cast(^Client_Refusal_Run)data).client)
		},
		on_done = proc(data: rawptr) {
			run := cast(^Client_Refusal_Run)data
			client_destroy(&run.client)
			sync.post(&run.done)
		},
	}
	assert(spawn(&r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	testing.expect(t, finished, "the client finished")
	if !finished {
		_ = cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
	}
	testing.expect_value(t, run.error, General_Error.Invalid_Config)
	testing.expect_value(t, run.http, HTTP_Error.Invalid_URL)

	testing.expect_value(t, wait_idle(&r), nil)
	shutdown(&r)
	testing.expect_value(t, join(&r), nil)
	testing.expect_value(t, destroy(&r), nil)
}

Client_Scheme_Run :: struct {
	r:       ^Runtime,
	task:    Task,
	client:  Client,
	begun:   bool,
	request: HTTP_Request,
	x:       Client_Exchange,
	errors:  [2]Error,
	https:   Error,
	http:    Error,
	done:    sync.Sema,
}

// The URL's scheme must match the client's transport: https over a client
// without TLS would go out in clear text, http over a client with TLS is not
// an https origin. The URL's host and port are not compared with the dial
// target. The TLS client is a plain one marked secure: the check reads only
// that mark and nothing is dialed.
@(test)
client_refuses_a_url_whose_scheme_does_not_match_its_transport :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(&r) == nil)

	run := new(Client_Scheme_Run)
	defer free(run)
	run.r = &r
	run.task = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^Client_Scheme_Run)data
			c := &run.client
			if !run.begun {
				run.begun = true
				assert(client_begin(c, &run.task, {dial = {host = "127.0.0.1", port = 80}, protocols = {.HTTP1}}) == nil)
				run.request = {
					method = .GET,
					url    = "https://example.com/",
				}
				run.errors[0] = client_exchange_begin(c, &run.x, &run.request)
				run.https = client_exchange_failure(&run.x)
				client_exchange_destroy(&run.x)
				c._secure = true
				run.request.url = "http://example.com/"
				run.errors[1] = client_exchange_begin(c, &run.x, &run.request)
				run.http = client_exchange_failure(&run.x)
				client_exchange_destroy(&run.x)
				_ = client_shutdown(c, {})
			}

			return client_resume(c)
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return client_cancel(&(cast(^Client_Scheme_Run)data).client)
		},
		on_done = proc(data: rawptr) {
			run := cast(^Client_Scheme_Run)data
			client_destroy(&run.client)
			sync.post(&run.done)
		},
	}
	assert(spawn(&r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	testing.expect(t, finished, "the client finished")
	if !finished {
		_ = cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
	}
	testing.expect_value(t, run.errors[0], General_Error.Invalid_Config)
	testing.expect_value(t, run.https, HTTP_Error.Insecure_URL)
	testing.expect_value(t, run.errors[1], General_Error.Invalid_Config)
	testing.expect_value(t, run.http, HTTP_Error.Invalid_URL)

	testing.expect_value(t, wait_idle(&r), nil)
	shutdown(&r)
	testing.expect_value(t, join(&r), nil)
	testing.expect_value(t, destroy(&r), nil)
}

// A dial that failed with a TLS cause while another connection could still
// serve the queue leaves that cause for the queued requests that fail after
// it (Failure.tls says why the dial did). A later dial that succeeded makes
// it stale: a request that queues behind the live pool and fails for its own
// reason (its deadline) must not report a certificate problem from a dial
// that has since been retried with success.
@(test)
client_forgets_a_dial_tls_failure_once_a_dial_succeeds :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	c := Client {
		_runtime = &r,
		_config  = {protocols = {.HTTP1, .HTTP2}, max_connections = 4},
		_known   = true,
	}
	get := HTTP_Request {
		method = .GET,
	}
	failed := Client_Connection {
		state = .Quiesce,
	}
	busy := Client_Connection {
		state = .Busy,
	}
	append(&c._conns, &failed, &busy)
	defer delete(c._conns)
	bad_certificate: TLS_Error = TLS_Protocol_Error.Bad_Certificate
	client_dial_failed(&c, &failed, net.Connection_Error.Protocol_Failed, bad_certificate)
	testing.expect_value(t, c._dial_tls, bad_certificate)

	// While no dial succeeded, a queued request that fails carries the cause.
	before := Client_Exchange {
		_state   = .Queued,
		_request = &get,
		_client  = &c,
	}
	client_exchange_fail(&before, .Deadline_Exceeded)
	testing.expect_value(t, before._failure.tls, bad_certificate)

	// A dial succeeded: the cause is stale, and a later queued failure has none.
	client_dial_succeeded(&c)
	testing.expect_value(t, c._dial_tls, nil)
	testing.expect_value(t, c._dial_failures, 0)
	after := Client_Exchange {
		_state   = .Queued,
		_request = &get,
		_client  = &c,
	}
	client_exchange_fail(&after, .Deadline_Exceeded)
	testing.expect_value(t, after._error, .Deadline_Exceeded)
	testing.expect_value(t, after._failure.tls, nil)
}

// A request HTTP/3 did not process (H3_REQUEST_REJECTED) is sent again; when
// HTTP/3 cannot begin it again, it goes to TCP by the same rules as the first
// fallback (client_h3_fallback): without a caller's deadline, head_timeout
// bounds the TCP attempt from here, not the remainder of what HTTP/3 spent.
// Before, this branch queued the request with its old deadline, which could
// already have passed.
@(test)
client_h3_retry_to_tcp_refreshes_a_head_bound_deadline :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	// A pool that was never begun: the second h3 begin fails at once.
	pool: H3_Pool
	settings, valid := client_config_resolve({dial = {host = "127.0.0.1", port = 443, tls = Dial_TLS{}}, protocols = {.HTTP1, .HTTP3}, h3_pool = &pool})
	testing.expect(t, valid)
	c := Client {
		_runtime = &r,
		_config  = settings,
	}
	get := HTTP_Request {
		method = .GET,
	}
	passed := Deadline{at = 1, epoch = r.epoch}
	x := Client_Exchange {
		_request        = &get,
		_content_length = -1,
		_state          = .H3,
		_tcp_deadline   = passed,
		_head_bound     = true,
	}
	x._h3._error = .Peer_Reset
	x._h3._failure.client = .Request_Rejected
	testing.expect(t, client_h3_retry(&c, &x), "the request was sent again")
	testing.expect_value(t, x._state, Client_Exchange_State.Queued)
	testing.expect(t, x._retried && x._fell_back, "retried, then queued for TCP")
	testing.expect_value(t, x._failure.h3.client, H3_Client_Error.Request_Rejected)
	left := time.Duration(x._tcp_deadline.at - deadline_after(&r, 0).at)
	testing.expectf(t, left > CLIENT_DEFAULT_TIMEOUT - time.Second, "TCP gets head_timeout from the retry: %v", left)
}

// A server that began to answer did process the request: once a head, 1xx
// included, arrived, H3_REQUEST_REJECTED no longer lets the request go again.
@(test)
client_h3_retry_refuses_a_request_whose_response_started :: proc(t: ^testing.T) {
	get := HTTP_Request {
		method = .GET,
	}
	for field in ([]string{"head", "started"}) {
		c: Client
		x := Client_Exchange {
			_request        = &get,
			_content_length = -1,
			_state          = .H3,
		}
		x._h3._error = .Peer_Reset
		x._h3._failure.client = .Request_Rejected
		if field == "head" {
			x._h3._head = true
		} else {
			x._h3._started = true
		}
		testing.expectf(t, !client_h3_retry(&c, &x), "%s: the request was sent again", field)
		testing.expect_value(t, x._state, Client_Exchange_State.H3)
		testing.expect(t, !x._retried, "marked retried")
	}
}

// client_h3_retry sends an HTTP/3 request again when the server rejected it,
// and when its reused lane was lost before the server acknowledged any of it:
// always when the request never left, otherwise only for an idempotent
// method, since the acknowledgement can be lost after the server read it.
@(test)
client_h3_retry_cause_takes_a_lost_lane_for_a_request_the_server_cannot_have_read :: proc(t: ^testing.T) {
	get := HTTP_Request {
		method = .GET,
	}
	post := HTTP_Request {
		method = .POST,
	}
	x := Client_Exchange {
		_request = &get,
	}
	testing.expect(t, !client_h3_retry_cause(&x), "nothing to retry for")

	x._h3._failure.client = .Request_Rejected
	testing.expect(t, client_h3_retry_cause(&x), "a rejected request")

	x._h3._failure.client = .Deadline
	x._h3._failure.lane_lost = true
	testing.expect(t, client_h3_retry_cause(&x), "a GET on a lost lane")

	x._request = &post
	x._h3._on_wire = true
	testing.expect(t, !client_h3_retry_cause(&x), "a POST that reached the wire on a lost lane")

	// The server cannot have read a request that never left, whatever its
	// method (RFC 9114 section 4.1.1), as the pool decides.
	x._h3._on_wire = false
	testing.expect(t, client_h3_retry_cause(&x), "a POST that never left a lost lane")
}

// client_shutdown refuses a Deadline of another runtime's epoch with
// .Invalid_Config, as client_exchange_begin does, instead of draining for
// whatever its clock value means here; nothing is shut down.
@(test)
client_shutdown_refuses_a_deadline_of_another_runtime :: proc(t: ^testing.T) {
	_, error, closing := run_on_task(t, proc(p: ^Wait_Probe) {
		c := new(Client)
		defer free(c)
		c._self = c
		c._task = &p.task
		c._runtime = &p.r
		p.error = client_shutdown(c, {at = 1, epoch = p.r.epoch + 1})
		p.flag = c._closing
	})
	testing.expect_value(t, error, General_Error.Invalid_Config)
	testing.expect(t, !closing, "an invalid deadline shut the client down")
}

// Client_Config.dial.connect_attempt_delay below zero is refused at
// client_begin (client_config_resolve), as dial_begin refuses it, instead of
// failing the first request's dial with .Invalid_Config.
@(test)
client_config_refuses_a_negative_connect_attempt_delay :: proc(t: ^testing.T) {
	_, valid := client_config_resolve({dial = {host = "127.0.0.1", port = 80, connect_attempt_delay = -time.Millisecond}})
	testing.expect(t, !valid, "a negative delay was accepted")
	_, zero := client_config_resolve({dial = {host = "127.0.0.1", port = 80}})
	testing.expect(t, zero, "the default delay")
}

// The clients' body idle clock (Idle_Clock): a check that comes 5 s late,
// the client task not having run, charges one tick (http.RATE_TICK), so a 2 s
// bound does not expire on it; checks a tick apart do, once they charged the
// bound; the deadline is a tick on at most; stopping clears it.
@(test)
idle_clock_charges_a_late_check_one_tick :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	c: Idle_Clock
	testing.expect(t, !idle_clock_expired(&c, &r), "a clock that does not run")
	testing.expect_value(t, idle_clock_deadline(&c, &r), Deadline{})
	idle_clock_arm(&c, &r, 2 * time.Second)
	testing.expect(t, c.armed)
	// The task last checked 5 s ago.
	c.account.last -= i64(5 * time.Second)
	testing.expect(t, !idle_clock_expired(&c, &r), "a late check expired the clock")
	testing.expect_value(t, c.account.charged, http.RATE_TICK)
	// On-time checks charge the rest: 0.5 s more is not the bound yet, 0.6 s
	// more passes it.
	c.account.last -= i64(500 * time.Millisecond)
	testing.expect(t, !idle_clock_expired(&c, &r), "1.5 s charged of 2 s")
	c.account.last -= i64(600 * time.Millisecond)
	testing.expect(t, idle_clock_expired(&c, &r), "a peer silent for the bound")
	deadline := idle_clock_deadline(&c, &r)
	testing.expect(t, deadline.at - deadline_after(&r, 0).at <= i64(time.Millisecond), "the deadline of an expired clock")
	idle_clock_stop(&c)
	testing.expect(t, !c.armed && !idle_clock_expired(&c, &r))
	idle_clock_arm(&c, &r, 10 * time.Second)
	deadline = idle_clock_deadline(&c, &r)
	testing.expect(t, deadline.at - deadline_after(&r, 0).at <= i64(http.RATE_TICK), "a check at most a tick on")
}

Client_Exchange_Config_Run :: struct {
	r:        ^Runtime,
	task:     Task,
	client:   Client,
	begun:    bool,
	requests: [3]HTTP_Request,
	xs:       [3]Client_Exchange,
	errors:   [3]Error,
	head_bound: [2]bool,
	deadline: Deadline,
	done:     sync.Sema,
}

@(test)
client_exchange_config_deadline_is_checked :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(&r) == nil)

	run := new(Client_Exchange_Config_Run)
	defer free(run)
	run.r = &r
	run.task = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^Client_Exchange_Config_Run)data
			c := &run.client
			if !run.begun {
				run.begun = true
				assert(client_begin(c, &run.task, {dial = {host = "127.0.0.1", port = 80}, protocols = {.HTTP1}}) == nil)
				for &request in run.requests {
					request = {
						method = .GET,
						url    = "http://127.0.0.1/",
					}
				}
				run.errors[0] = client_exchange_begin(c, &run.xs[0], &run.requests[0], -1, {deadline = {at = 5, epoch = 1}})
				run.errors[1] = client_exchange_begin(c, &run.xs[1], &run.requests[1], -1, {deadline = CLIENT_NO_DEADLINE})
				run.errors[2] = client_exchange_begin(c, &run.xs[2], &run.requests[2])
				run.head_bound = {run.xs[1]._head_bound, run.xs[2]._head_bound}
				run.deadline = run.xs[1]._deadline
				client_exchange_destroy(&run.xs[1])
				client_exchange_destroy(&run.xs[2])
				_ = client_shutdown(c, {})
			}

			return client_resume(c)
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return client_cancel(&(cast(^Client_Exchange_Config_Run)data).client)
		},
		on_done = proc(data: rawptr) {
			run := cast(^Client_Exchange_Config_Run)data
			client_destroy(&run.client)
			sync.post(&run.done)
		},
	}
	assert(spawn(&r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	testing.expect(t, finished, "the client finished")
	if !finished {
		_ = cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
	}
	testing.expect_value(t, run.errors[0], General_Error.Invalid_Config)
	testing.expect_value(t, run.errors[1], nil)
	testing.expect_value(t, run.deadline, Deadline{})
	testing.expect(t, !run.head_bound[0], "CLIENT_NO_DEADLINE leaves the head unbound")
	testing.expect_value(t, run.errors[2], nil)
	testing.expect(t, run.head_bound[1], "no config bounds the head by head_timeout")

	testing.expect_value(t, wait_idle(&r), nil)
	shutdown(&r)
	testing.expect_value(t, join(&r), nil)
	testing.expect_value(t, destroy(&r), nil)
}

// A request HTTP/3 ended without a response goes to TCP when surf's rule
// allows it (a GET or HEAD without a body, none of it on the wire), or when
// the server cannot have processed it (it rejected it, or none of it reached
// the wire) and its body can be sent again (none of it pushed): RFC 9114
// sections 4.1.1 and 5.2 let such a request be retried whatever its method.
// A retry whose HTTP/3 begin fails (here: the client has no h3_pool) asks the
// same: a rejected POST with nothing pushed goes to TCP; a POST that failed
// once on the wire without a rejection, or whose body was pushed, does not.
@(test)
client_h3_goes_to_tcp_when_unprocessed_and_replayable :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	c := Client {
		_runtime = &r,
		_config  = {protocols = {.HTTP1, .HTTP3}},
	}
	failed :: proc(c: ^Client, request: ^HTTP_Request, length: i64, rejected: bool) -> Client_Exchange {
		x := Client_Exchange {
			_client         = c,
			_state          = .H3,
			_request        = request,
			_content_length = length,
			_head_bound     = true,
		}
		x._h3._error = .Peer_Reset
		if rejected {
			x._h3._failure.client = .Request_Rejected
		}

		return x
	}

	post := HTTP_Request {
		method = .POST,
	}
	x := failed(&c, &post, 5, true)
	testing.expect(t, client_h3_retry(&c, &x), "the rejected POST is retried")
	testing.expectf(t, x._state == .Queued && x._fell_back, "the rejected POST goes to TCP: state %v", x._state)
	testing.expect_value(t, x._failure.h3.client, http3.Client_Error.Request_Rejected)

	x = failed(&c, &post, 5, false)
	testing.expect(t, !client_tcp_allowed(&c, &x, true), "a POST that failed on the wire without a rejection")
	testing.expect(t, client_tcp_allowed(&c, &x, false), "a POST none of which reached the wire")
	x = failed(&c, &post, 5, true)
	x._written = 5
	testing.expect(t, !client_tcp_allowed(&c, &x, true), "a rejected POST whose body was pushed")

	get := HTTP_Request {
		method = .GET,
	}
	x = failed(&c, &get, -1, true)
	testing.expect(t, client_h3_retry(&c, &x), "the rejected GET is retried")
	testing.expectf(t, x._state == .Queued && x._fell_back, "the GET falls back to TCP: state %v", x._state)
	x = failed(&c, &get, -1, false)
	testing.expect(t, client_tcp_allowed(&c, &x, false), "a GET none of which reached the wire")
	testing.expect(t, !client_tcp_allowed(&c, &x, true), "a GET that failed on the wire without a rejection")

	only := Client {
		_runtime = &r,
		_config  = {protocols = {.HTTP3}},
	}
	x = failed(&only, &post, 5, true)
	testing.expect(t, !client_tcp_allowed(&only, &x, true), "a rejected POST on a client without TCP")
}
