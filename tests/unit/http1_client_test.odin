package async

import "core:net"
import "core:testing"
import "budget"
import "http"
import v1 "http/v1"

@(test)
h1_client_request_check :: proc(t: ^testing.T) {
	ok := http.Request {
		method  = .POST,
		url     = "http://example.test/a",
		headers = {{"X-A", "b"}},
	}
	testing.expect_value(t, h1_exchange_check(&ok, 10), nil)
	// -1 with an empty body is a chunked upload: GET sends no body.
	testing.expect_value(t, h1_exchange_check(&ok, -1), nil)
	get := http.Request {
		method = .GET,
		url    = "http://example.test/",
	}
	testing.expect_value(t, h1_exchange_check(&get, -1), HTTP_Error.Invalid_Method)
	reserved := http.Request {
		url     = "http://example.test/",
		headers = {{"Connection", "close"}},
	}
	testing.expect_value(t, h1_exchange_check(&reserved, 0), HTTP_Error.Reserved_Header)
	bad := http.Request {
		url = "ftp://example.test/",
	}
	testing.expect_value(t, h1_exchange_check(&bad, 0), HTTP_Error.Invalid_URL)
	upgrade := http.Request {
		url     = "http://example.test/",
		headers = {{"Upgrade", "websocket"}},
	}
	testing.expect_value(t, h1_exchange_check(&upgrade, 0), nil)
	testing.expect_value(t, h1_request_profile(&upgrade, true), v1.Request_Profile.Upgrade)
	testing.expect_value(t, h1_request_profile(&ok, true), v1.Request_Profile.Close)
	testing.expect_value(t, h1_request_profile(&ok, false), v1.Request_Profile.Keep_Alive)
	testing.expect_value(t, h1_exchange_check(nil, 0), HTTP_Error.Invalid_Config)
}

@(test)
h1_client_config_defaults_and_bounds :: proc(t: ^testing.T) {
	resolved, valid := h1_client_config(nil, {decode = {.Identity, .Gzip}})
	testing.expect(t, valid)
	// A response head may take 64 KiB by default (D2-29).
	testing.expect_value(t, resolved.max_head_bytes, http.MAX_RECEIVED_HEADER_SIZE)
	testing.expect_value(t, resolved.max_response_body_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, resolved.max_decoded_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, resolved.max_informational, H1_DEFAULT_INFORMATIONAL)
	testing.expect(t, resolved.decode == {.Gzip})
	testing.expect_value(t, resolved.body_idle_timeout, CLIENT_DEFAULT_BODY_IDLE_TIMEOUT)
	off, off_valid := h1_client_config(nil, {body_idle_timeout = CLIENT_BODY_IDLE_OFF})
	testing.expect(t, off_valid && off.body_idle_timeout == CLIENT_BODY_IDLE_OFF, "CLIENT_BODY_IDLE_OFF turns the bound off")
	testing.expect_value(t, resolved.max_drain_bytes, i64(H1_DEFAULT_MAX_DRAIN_BYTES))
	drain_off, drain_off_valid := h1_client_config(nil, {max_drain_bytes = H1_DRAIN_OFF})
	testing.expect(t, drain_off_valid && drain_off.max_drain_bytes == H1_DRAIN_OFF, "H1_DRAIN_OFF never drains")
	for config in ([]H1_Exchange_Config {
			{max_drain_bytes = -2},
			{max_drain_bytes = http.MAX_BODY_SIZE + 1},
			{body_idle_timeout = -2},
			{max_head_bytes = http.MAX_RECEIVED_HEADER_SIZE + 1},
			{max_head_bytes = -1},
			{max_response_body_bytes = http.MAX_BODY_SIZE + 1},
			{max_response_body_bytes = -1},
			{max_decoded_bytes = http.MAX_BODY_SIZE + 1},
			{max_decoded_bytes = -1},
			{max_informational = -1},
		}) {
		_, ok := h1_client_config(nil, config)
		testing.expectf(t, !ok, "%v accepted", config)
	}
}

// A failure keeps the first Error and http.Error it was given and ends reuse;
// a budget refusal is recorded only before any failure and only once.
// h1_exchange_failure reports all three, h1_exchange_cancel adds .Cancelled
// to an exchange that has not failed and keeps an earlier failure, and
// h1_io_failure tells a deadline from any other I/O failure.
@(test)
h1_client_failure_keeps_the_first_cause :: proc(t: ^testing.T) {
	testing.expect_value(t, h1_io_failure(.Deadline_Exceeded), http.HTTP_Error.Deadline_Failed)
	testing.expect_value(t, h1_io_failure(.EOF), http.HTTP_Error.IO_Failed)
	testing.expect_value(t, h1_io_failure(net.Connection_Error.Protocol_Failed), http.HTTP_Error.IO_Failed)

	x := new(H1_Exchange)
	defer free(x)
	x._self = x
	x._reuse = true
	h1_exchange_refused(x, .Limit_Exceeded)
	h1_exchange_refused(x, .Closed)
	testing.expect_value(t, x._budget_failure, budget.Scope_Error.Limit_Exceeded)
	first := h1_exchange_fail(x, .Capacity, .Body_Oversized)
	testing.expect_value(t, first, .Capacity)
	again := h1_exchange_fail(x, .EOF, .IO_Failed)
	testing.expect_value(t, again, .Capacity)
	testing.expect(t, !x._reuse, "a failed exchange is not reusable")
	h1_exchange_cancel(x)
	// The cause is the budget's refusal behind the .Capacity and the
	// Body_Oversized the exchange recorded.
	testing.expect_value(t, h1_exchange_failure(x), budget.Scope_Error.Limit_Exceeded)
	testing.expect_value(t, x._error, .Capacity)
	testing.expect_value(t, x._failure, http.HTTP_Error.Body_Oversized)

	// A refusal after the failure is not recorded.
	y := new(H1_Exchange)
	defer free(y)
	y._self = y
	h1_exchange_cancel(y)
	h1_exchange_refused(y, .Closed)
	testing.expect_value(t, h1_exchange_failure(y), .Host_Cancelled)
	testing.expect_value(t, y._budget_failure, budget.Scope_Error.None)

	// A nil or unbegun exchange reports no failure, and a cancel leaves it as it was.
	testing.expect_value(t, h1_exchange_failure(nil), nil)
	z: H1_Exchange
	h1_exchange_cancel(&z)
	testing.expect_value(t, z._error, nil)
}

// The state the client reads off an exchange: the body still pending, the
// response complete, reusable, what went on the wire, and the detach that
// hands back the Stream and the bytes read past the response. An unbegun
// exchange reports none of it, and h1_exchange_destroy zeroes a begun one and
// does nothing a second time.
@(test)
h1_client_exchange_state_follows_its_record :: proc(t: ^testing.T) {
	unbegun: H1_Exchange
	testing.expect(t, !h1_exchange_valid(&unbegun) && !h1_exchange_valid(nil))
	testing.expect(t, !h1_exchange_response_complete(&unbegun))
	testing.expect(t, !h1_exchange_reusable(&unbegun))
	on_wire, started := h1_exchange_sent(&unbegun)
	testing.expect(t, !on_wire && !started)
	_, detached := h1_exchange_detach(&unbegun)
	testing.expect(t, !detached)

	stream: Stream
	received := [8]u8{'H', 'T', 'T', 'P', 'n', 'e', 'x', 't'}
	x := new(H1_Exchange)
	defer free(x)
	x._self = x
	x._stream = &stream
	x._content_length = 10
	x._body_sent = 4
	testing.expect(t, h1_exchange_body_pending(x), "6 of 10 bytes to come")
	x._body_sent = 10
	testing.expect(t, !h1_exchange_body_pending(x), "the whole Content-Length body was pushed")
	x._chunked = true
	testing.expect(t, h1_exchange_body_pending(x), "a chunked body until it ends")
	x._ending = true
	testing.expect(t, !h1_exchange_body_pending(x), "the last chunk is queued")
	x._ending, x._request_finished = false, true
	testing.expect(t, !h1_exchange_body_pending(x), "the request finished")

	on_wire, started = h1_exchange_sent(x)
	testing.expect(t, !on_wire && !started)
	x._request_bytes, x._response_started = 1, true
	on_wire, started = h1_exchange_sent(x)
	testing.expect(t, on_wire && started)

	// The head without the end of the body: neither complete nor detachable.
	x._have_head = true
	x._reuse = true
	x._in, x._in_at, x._in_used = received[:], 4, 8
	testing.expect(t, !h1_exchange_response_complete(x))
	_, detached = h1_exchange_detach(x)
	testing.expect(t, !detached)
	x._body_done = true
	// Decoding: not until the decoder reported the end.
	x._decoding = true
	testing.expect(t, !h1_exchange_response_complete(x))
	_, detached = h1_exchange_detach(x)
	testing.expect(t, !detached)
	x._decoded_done = true
	testing.expect(t, h1_exchange_response_complete(x))
	testing.expect(t, h1_exchange_reusable(x))
	upgrade, ok := h1_exchange_detach(x)
	testing.expect(t, ok)
	testing.expect(t, upgrade.stream == &stream, "the caller's Stream")
	testing.expect_value(t, string(upgrade.prefetched), "next")
	// Reuse needs the whole request sent and the server's consent.
	x._request_finished = false
	testing.expect(t, !h1_exchange_reusable(x))
	x._request_finished, x._reuse = true, false
	testing.expect(t, !h1_exchange_reusable(x))
	// A failed exchange is not complete.
	x._reuse = true
	_ = h1_exchange_fail(x, .EOF, .IO_Failed)
	testing.expect(t, !h1_exchange_response_complete(x) && !h1_exchange_reusable(x))

	x._in = nil
	h1_exchange_destroy(x)
	testing.expect(t, x._self == nil && x._stream == nil, "destroy zeroed the exchange")
	h1_exchange_destroy(x)
	h1_exchange_destroy(nil)
	testing.expect(t, stream._self == nil, "the Stream was not touched")
}

// A response head that fills the largest buffer without ending is over the
// limit: .Capacity with .Header_Oversized, as h1_exchange_head says, not a
// protocol failure.
@(test)
h1_client_oversized_head_is_capacity :: proc(t: ^testing.T) {
	x: H1_Exchange
	x._config.max_head_bytes = http.MAX_HEADER_SIZE
	x._in = make([]u8, http.MAX_HEADER_SIZE)
	defer delete(x._in)
	head := "HTTP/1.1 200 OK\r\nX-Long: "
	copy(x._in, head)
	for i in len(head) ..< len(x._in) {
		x._in[i] = 'a'
	}
	x._in_used = len(x._in)
	decoded, error := h1_exchange_decode_head(&x)
	testing.expect(t, !decoded)
	testing.expect_value(t, error, General_Error.Capacity)
	testing.expect_value(t, x._failure, http.Error(http.HTTP_Error.Header_Oversized))
}

// RFC 9110 section 7.8: a 101 switches only with a nonempty Upgrade field and
// "upgrade" listed in Connection.
@(test)
h1_response_switches_needs_upgrade_and_connection :: proc(t: ^testing.T) {
	testing.expect(t, h1_response_switches({{"Upgrade", "websocket"}, {"Connection", "keep-alive, Upgrade"}}))
	testing.expect(t, h1_response_switches({{"connection", "upgrade"}, {"upgrade", "h2c"}}))
	testing.expect(t, !h1_response_switches({{"Connection", "upgrade"}}))
	testing.expect(t, !h1_response_switches({{"Upgrade", "websocket"}}))
	testing.expect(t, !h1_response_switches({{"Upgrade", " "}, {"Connection", "upgrade"}}))
	testing.expect(t, !h1_response_switches({{"Upgrade", "websocket"}, {"Connection", "upgraded"}}))
}

// A caller that holds the response head of an HTTP/1.1 exchange over TLS and
// does not read the body does not ask for readable: the Stream would return at
// once while decrypted bytes wait unread, and the task would spin. With nothing
// to wait for the Stream pumps its bridge; this one is abandoned, so the wait
// fails the exchange with the Stream's error, which proves no read was armed.
// Before, the wait returned nil on every call.
@(test)
h1_exchange_wait_does_not_arm_a_read_while_the_caller_holds_the_head :: proc(t: ^testing.T) {
	yields, _, _ := run_on_task(t, proc(p: ^Wait_Probe) {
		bridge := new(Stream_Bridge)
		defer free(bridge)
		bridge.abandoned = true
		tls := new(Stream_TLS)
		defer free(tls)
		tls.staging = make([]u8, 16)
		defer delete(tls.staging)
		tls.staged_end = 16
		stream := new(Stream)
		defer free(stream)
		stream._self = stream
		stream._runtime = &p.r
		stream._task = &p.task
		stream._phase = .Open
		stream._bridge = bridge
		stream._tls = tls
		x := new(H1_Exchange)
		defer free(x)
		x._self = x
		x._runtime = &p.r
		x._task = &p.task
		x._stream = stream
		x._request_finished = true
		x._have_head = true
		for _ in 0 ..< 8 {
			if h1_exchange_wait(x) == nil {
				p.yields += 1
			}
		}
	})
	testing.expectf(t, yields <= 1, "returned nil %d times", yields)
}
