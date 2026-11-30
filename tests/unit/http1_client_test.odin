package async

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
	testing.expect_value(t, h1_exchange_check(&ok, 10).http.kind, http.Error_Kind.None)
	// -1 with an empty body is a chunked upload: GET sends no body.
	testing.expect_value(t, h1_exchange_check(&ok, -1).http.kind, http.Error_Kind.None)
	get := http.Request {
		method = .GET,
		url    = "http://example.test/",
	}
	testing.expect_value(t, h1_exchange_check(&get, -1).http.kind, http.Error_Kind.Invalid_Method)
	testing.expect_value(t, h1_exchange_check(&get, -1).error.kind, Error_Kind.Invalid_Config)
	reserved := http.Request {
		url     = "http://example.test/",
		headers = {{"Connection", "close"}},
	}
	testing.expect_value(t, h1_exchange_check(&reserved, 0).http.kind, http.Error_Kind.Reserved_Header)
	bad := http.Request {
		url = "ftp://example.test/",
	}
	testing.expect_value(t, h1_exchange_check(&bad, 0).http.kind, http.Error_Kind.Invalid_URL)
	upgrade := http.Request {
		url     = "http://example.test/",
		headers = {{"Upgrade", "websocket"}},
	}
	testing.expect_value(t, h1_exchange_check(&upgrade, 0).http.kind, http.Error_Kind.None)
	testing.expect_value(t, h1_request_profile(&upgrade, true), v1.Request_Profile.Upgrade)
	testing.expect_value(t, h1_request_profile(&ok, true), v1.Request_Profile.Close)
	testing.expect_value(t, h1_request_profile(&ok, false), v1.Request_Profile.Keep_Alive)
	testing.expect_value(t, h1_exchange_check(nil, 0).http.kind, http.Error_Kind.Invalid_Config)
}

@(test)
h1_client_config_defaults_and_bounds :: proc(t: ^testing.T) {
	resolved, valid := h1_client_config(nil, {decode = {.Identity, .Gzip}})
	testing.expect(t, valid)
	testing.expect_value(t, resolved.max_head_bytes, http.MAX_HEADER_SIZE)
	testing.expect_value(t, resolved.max_response_body_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, resolved.max_decoded_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, resolved.max_informational, H1_DEFAULT_INFORMATIONAL)
	testing.expect(t, resolved.decode == {.Gzip})
	for config in ([]H1_Exchange_Config {
			{max_head_bytes = http.MAX_HEADER_SIZE + 1},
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
	testing.expect_value(t, h1_io_failure({kind = .Timeout}), http.Error{kind = .Deadline_Failed})
	testing.expect_value(t, h1_io_failure({kind = .Peer_Closed}), http.Error{kind = .IO_Failed})
	testing.expect_value(t, h1_io_failure({kind = .Network_Error}), http.Error{kind = .IO_Failed})

	x := new(H1_Exchange)
	defer free(x)
	x._self = x
	x._reuse = true
	h1_exchange_refused(x, .Limit_Exceeded)
	h1_exchange_refused(x, .Closed)
	testing.expect_value(t, x._budget_failure, budget.Scope_Error.Limit_Exceeded)
	first := h1_exchange_fail(x, {kind = .Capacity}, {kind = .Body_Oversized})
	testing.expect_value(t, first.kind, Error_Kind.Capacity)
	again := h1_exchange_fail(x, {kind = .Peer_Closed}, {kind = .IO_Failed})
	testing.expect_value(t, again.kind, Error_Kind.Capacity)
	testing.expect(t, !x._reuse, "a failed exchange is not reusable")
	h1_exchange_cancel(x)
	failure := h1_exchange_failure(x)
	testing.expect_value(t, failure.error.kind, Error_Kind.Capacity)
	testing.expect_value(t, failure.http.kind, http.Error_Kind.Body_Oversized)
	testing.expect_value(t, failure.budget, budget.Scope_Error.Limit_Exceeded)

	// A refusal after the failure is not recorded.
	y := new(H1_Exchange)
	defer free(y)
	y._self = y
	h1_exchange_cancel(y)
	h1_exchange_refused(y, .Closed)
	testing.expect_value(t, h1_exchange_failure(y).error.kind, Error_Kind.Cancelled)
	testing.expect_value(t, h1_exchange_failure(y).budget, budget.Scope_Error.None)

	// A nil or unbegun exchange reports no failure, and a cancel leaves it as it was.
	testing.expect_value(t, h1_exchange_failure(nil), H1_Failure{})
	z: H1_Exchange
	h1_exchange_cancel(&z)
	testing.expect_value(t, z._error.kind, Error_Kind.None)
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
	_ = h1_exchange_fail(x, {kind = .Peer_Closed}, {kind = .IO_Failed})
	testing.expect(t, !h1_exchange_response_complete(x) && !h1_exchange_reusable(x))

	x._in = nil
	h1_exchange_destroy(x)
	testing.expect(t, x._self == nil && x._stream == nil, "destroy zeroed the exchange")
	h1_exchange_destroy(x)
	h1_exchange_destroy(nil)
	testing.expect(t, stream._self == nil, "the Stream was not touched")
}
