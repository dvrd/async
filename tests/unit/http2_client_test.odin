package async

import "base:runtime"
import "core:mem"
import "core:testing"
import "core:time"
import budget "budget"
import http "http"
import hpack "http/hpack"
import http2 "http/v2"

@(test)
h2_client_default_limits_are_surfs :: proc(t: ^testing.T) {
	testing.expect_value(t, http2.limits_validate(H2_CLIENT_DEFAULT_LIMITS), nil)
	testing.expect_value(t, H2_CLIENT_DEFAULT_LIMITS.streams, 8)
	testing.expect_value(t, H2_CLIENT_DEFAULT_LIMITS.reserved_streams, 0)
	testing.expect_value(t, H2_CLIENT_DEFAULT_LIMITS.work_per_feed, 8192)
	testing.expect_value(t, H2_CLIENT_DEFAULT_LIMITS.events, 32)
	// The receive side (plan 079): a fixed 16 MiB budget per connection, a
	// 64 KiB stream window that grows to 4 MiB while read.
	testing.expect_value(t, http2.receive_window_effective(H2_CLIENT_DEFAULT_LIMITS), i64(16 << 20))
	testing.expect_value(t, http2.stream_receive_window_effective(H2_CLIENT_DEFAULT_LIMITS), i64(65536))
	testing.expect_value(t, http2.stream_receive_window_max_effective(H2_CLIENT_DEFAULT_LIMITS), i64(4 << 20))
	server := H2_SERVER_DEFAULT_LIMITS
	testing.expect_value(t, http2.receive_window_effective(server), i64(1 << 20))
	testing.expect_value(t, http2.stream_receive_window_effective(server), i64(65536))
	testing.expect_value(t, http2.stream_receive_window_max_effective(server), i64(256 << 10))
}

// A zero configuration takes every default.
@(test)
h2_client_config_defaults :: proc(t: ^testing.T) {
	config, limits, valid := h2_client_config_resolve({})
	testing.expect(t, valid)
	testing.expect_value(t, limits, H2_CLIENT_DEFAULT_LIMITS)
	testing.expect(t, config.allocator.procedure != nil)
	testing.expect_value(t, config.ingress_bytes, 16 * mem.Kilobyte)
	testing.expect_value(t, config.settings_timeout, 10 * time.Second)
	testing.expect_value(t, config.max_response_body_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, config.max_decoded_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, config.max_informational, H2_DEFAULT_INFORMATIONAL)
	testing.expect_value(t, config.body_idle_timeout, CLIENT_DEFAULT_BODY_IDLE_TIMEOUT)
	testing.expect_value(t, config.limits, limits)
	// A limit set given whole is taken whole.
	mine := H2_CLIENT_DEFAULT_LIMITS
	mine.streams = 5
	_, taken, _ := h2_client_config_resolve({limits = mine})
	testing.expect_value(t, taken, mine)
}

@(test)
h2_client_config_rejects_invalid_settings :: proc(t: ^testing.T) {
	broken := H2_CLIENT_DEFAULT_LIMITS
	broken.frame_payload_bytes = 0
	none := H2_CLIENT_DEFAULT_LIMITS
	none.streams = 0
	small_pool := H2_CLIENT_DEFAULT_LIMITS
	small_pool.retained_body_bytes = small_pool.frame_payload_bytes - 1
	for config in ([]H2_Client_Config {
			{ingress_bytes = 8},
			{ingress_bytes = -1},
			{settings_timeout = -time.Second},
			{body_idle_timeout = -time.Second},
			{max_informational = -1},
			{max_response_body_bytes = -1},
			{max_response_body_bytes = http.MAX_BODY_SIZE + 1},
			{max_decoded_bytes = -1},
			{max_decoded_bytes = http.MAX_BODY_SIZE + 1},
			{limits = broken},
			{limits = none},
			{limits = small_pool},
		}) {
		_, _, valid := h2_client_config_resolve(config)
		testing.expectf(t, !valid, "%v is invalid", config)
	}
}

// A managed scope lowers the stream allowance to its stream limit.
@(test)
h2_client_config_follows_a_managed_scope :: proc(t: ^testing.T) {
	scope, error := budget.create_root({bytes = 1 << 30, streams = 3, jobs = 1})
	testing.expect_value(t, error, budget.Scope_Error.None)
	defer budget.release_scope(&scope)

	_, limits, valid := h2_client_config_resolve({scope = scope})
	testing.expect(t, valid)
	testing.expect_value(t, limits.streams, 3)
	// connection_limits name the child the connection opens: its streams apply.
	_, limits, valid = h2_client_config_resolve({scope = scope, connection_limits = {bytes = 1 << 20, streams = 2}})
	testing.expect(t, valid)
	testing.expect_value(t, limits.streams, 2)
}

@(test)
h2_accept_encoding_lists_the_decoded_codings :: proc(t: ^testing.T) {
	testing.expect_value(t, h2_accept_encoding({}), "")
	testing.expect_value(t, h2_accept_encoding({.Gzip}), "gzip")
	testing.expect_value(t, h2_accept_encoding({.Brotli}), "br")
	testing.expect_value(t, h2_accept_encoding({.Gzip, .Brotli}), "br, gzip")
	testing.expect_value(t, h2_accept_encoding({.Identity}), "")
}

// Sensitive fields are never indexed (surf h2_field, src/http2.odin:1165-1172).
@(test)
h2_client_fields_never_index_credentials :: proc(t: ^testing.T) {
	fields: [16]hpack.Field
	names: [256]u8
	headers: [16]http.Header
	request := http.Request {
		method  = .GET,
		url     = "https://example.com/",
		headers = {{"Authorization", "secret"}, {"Cookie", "a=1"}, {"Accept", "*/*"}, {"Proxy-Authorization", "p"}},
	}
	count, error := h2_client_fields(fields[:], names[:], headers[:], request, -1, "", "")
	testing.expect_value(t, error, nil)
	testing.expect_value(t, count, 8)
	for field in fields[:count] {
		sensitive := field.name == "authorization" || field.name == "cookie" || field.name == "proxy-authorization"
		testing.expectf(t, field.never_indexed == sensitive, "%s never_indexed=%v", field.name, field.never_indexed)
	}
}

// A Range request offers identity alone, as the HTTP/1.1 encoder writes it
// (request_accept_encoding_value of an empty set); any other request offers
// the client's codings, or nothing when it decodes none.
@(test)
h2_request_accept_offers_identity_for_a_range :: proc(t: ^testing.T) {
	testing.expect_value(t, h2_request_accept(true, "br, gzip"), "identity")
	testing.expect_value(t, h2_request_accept(true, ""), "identity")
	testing.expect_value(t, h2_request_accept(false, "br, gzip"), "br, gzip")
	testing.expect_value(t, h2_request_accept(false, ""), "")
}

// With codings to decode, accept-encoding is added when the request has none,
// and the caller's own is kept otherwise.
@(test)
h2_client_fields_advertise_accept_encoding :: proc(t: ^testing.T) {
	fields: [16]hpack.Field
	names: [256]u8
	headers: [16]http.Header
	request := http.Request {
		method = .GET,
		url    = "https://example.com/a",
	}
	count, error := h2_client_fields(fields[:], names[:], headers[:], request, -1, "", "br, gzip")
	testing.expect_value(t, error, nil)
	testing.expect_value(t, count, 5)
	testing.expect_value(t, fields[4].name, "accept-encoding")
	testing.expect_value(t, fields[4].value, "br, gzip")

	request.headers = {{"Accept-Encoding", "identity"}}
	count, error = h2_client_fields(fields[:], names[:], headers[:], request, -1, "", "br, gzip")
	testing.expect_value(t, error, nil)
	testing.expect_value(t, count, 5)
	testing.expect_value(t, fields[4].name, "accept-encoding")
	testing.expect_value(t, fields[4].value, "identity")
}

// The field capacity keeps one slot for accept-encoding; a request that fills
// the rest is still mapped, one that overflows it is Header_Limit.
@(test)
h2_client_fields_respect_capacity :: proc(t: ^testing.T) {
	fields: [6]hpack.Field
	names: [256]u8
	headers: [6]http.Header
	request := http.Request {
		method  = .GET,
		url     = "https://h/",
		headers = {{"a", "1"}},
	}
	count, error := h2_client_fields(fields[:], names[:], headers[:], request, -1, "", "gzip")
	testing.expect_value(t, error, nil)
	testing.expect_value(t, count, 6)
	request.headers = {{"a", "1"}, {"b", "2"}}
	_, error = h2_client_fields(fields[:], names[:], headers[:], request, -1, "", "gzip")
	testing.expect_value(t, error, http.HTTP_Error.Header_Limit)
}

// The calls refuse what is not a live exchange.
@(test)
h2_exchange_calls_refuse_an_unbegun_exchange :: proc(t: ^testing.T) {
	x: H2_Exchange
	_, error := h2_exchange_head(&x)
	testing.expect_value(t, error, .Not_Initialized)
	n, read := h2_exchange_read(&x, nil)
	testing.expect(t, n == 0 && read == .Not_Initialized)
	_, write := h2_exchange_write(&x, {1})
	testing.expect_value(t, write, .Not_Initialized)
	testing.expect_value(t, h2_exchange_finish(&x), .Not_Initialized)
	testing.expect(t, h2_exchange_trailers(&x) == nil)
	on_wire, started := h2_exchange_sent(&x)
	testing.expect(t, !on_wire && !started)
	h2_exchange_cancel(&x)
	h2_exchange_destroy(&x)
	c: H2_Client
	testing.expect(t, !h2_client_can_open(&c))
	testing.expect_value(t, h2_client_resume(&c), Resume_Result.Done)
	testing.expect_value(t, h2_client_shutdown(&c, {}), .Not_Initialized)
	request := http.Request{method = .GET, url = "https://h/"}
	testing.expect_value(t, h2_exchange_begin(&c, &x, &request), .Not_Initialized)
}

// A ws or wss URL parses, but it is no plain request: h2_exchange_begin
// refuses it with .Invalid_Config and h2_exchange_failure says .Invalid_URL,
// as h1_exchange_begin, h3_exchange_begin and the unified client do.
@(test)
h2_exchange_begin_refuses_a_websocket_url :: proc(t: ^testing.T) {
	_, error, refused := run_on_task(t, proc(p: ^Wait_Probe) {
		c := new(H2_Client)
		defer free(c)
		c._self = c
		c._driver.task = &p.task
		// No Stream to drive: the URL is refused before the connection is used.
		c._driven = true
		p.flag = true
		for url in ([]string{"ws://h/", "wss://h/chat", "WsS://h"}) {
			x := new(H2_Exchange)
			defer free(x)
			request := http.Request{method = .GET, url = url}
			begun := h2_exchange_begin(c, x, &request)
			failure := h2_exchange_failure(x)
			if begun != General_Error.Invalid_Config || failure != HTTP_Error.Invalid_URL {
				p.error = begun
				p.flag = false
			}
			testing.expectf(p.t, x._self != x, "%s: the exchange began", url)
		}
	})
	testing.expectf(t, refused, "a websocket URL was not refused (%v)", error)
}

// h2_exchange_destroy from a task that does not run the client is a
// programming error: it reaches wrong_task (a panic outside this test) and
// leaves the exchange alone. Before, it returned silently: the caller thought
// the exchange gone while it stayed registered on the client.
@(test)
h2_exchange_destroy_from_another_task_is_refused :: proc(t: ^testing.T) {
	wrong_task_observe_begin()
	_, _, kept := run_on_task(t, proc(p: ^Wait_Probe) {
		owner := new(Task)
		defer free(owner)
		c := new(H2_Client)
		defer free(c)
		x := new(H2_Exchange)
		defer free(x)
		c._self = c
		c._driver.task = owner
		x._self = x
		x._client = c
		h2_exchange_destroy(x)
		p.flag = x._self == x
	})
	seen := wrong_task_observe_end()
	testing.expect_value(t, seen.calls, 1)
	testing.expect_value(t, seen.name, "h2_exchange_destroy")
	testing.expect(t, kept, "the exchange was left alone")
}

// When the connection closes after the server's GOAWAY, an exchange on a
// stream above the GOAWAY's last stream identifier was not processed (RFC
// 9113 section 8.7) and says so, so the unified client sends it again, even
// when the engine's Not_Processed_Event for it never reached the client
// before the close (the peer's close came in the same read as its GOAWAY).
// One at or below the identifier fails as before, processed.
@(test)
h2_client_close_all_marks_streams_past_the_goaway_not_processed :: proc(t: ^testing.T) {
	c: H2_Client
	reap: [4]http2.Stream_Handle
	c._driver.reap = reap[:]
	below, above: H2_Exchange
	below._client, below._handle = &c, {stream_id = 1}
	above._client, above._handle = &c, {stream_id = 3}
	exchanges := []^H2_Exchange{&below, &above}
	c._exchanges = exchanges
	c._goaway, c._goaway_last = true, 1
	h2_client_close_all(&c)
	testing.expect_value(t, below._error, General_Error.EOF)
	testing.expect(t, !below._failure.not_processed, "the processed stream was marked not processed")
	testing.expect_value(t, above._error, General_Error.EOF)
	testing.expect(t, above._failure.not_processed, "the stream past the GOAWAY was not marked not processed")
}

// RFC 9110 sections 8.6 and 9.3.2: a HEAD response (and a 304) may carry the
// Content-Length of the selected representation without any content, so a
// length past max_response_body_bytes is not a body over the limit: the head
// is taken and the length recorded, as the HTTP/1.1 and HTTP/3 clients do.
// The same length on a GET's 200 still fails the exchange (Body_Oversized).
@(test)
h2_client_head_takes_a_head_response_past_the_body_limit :: proc(t: ^testing.T) {
	Case :: struct {
		method: string,
		status: u16,
		taken:  bool,
	}
	cases := []Case{{"HEAD", 200, true}, {"GET", 304, true}, {"GET", 200, false}}
	for row in cases {
		c: H2_Client
		c._self = &c
		c._config.max_response_body_bytes = 8 << 20
		reap: [2]http2.Stream_Handle
		c._driver.reap = reap[:]
		x: H2_Exchange
		x._self, x._client, x._handle = &x, &c, {stream_id = 1}
		x._method = row.method
		x._allocator = context.allocator
		event := http2.Headers_Event {
			stream     = x._handle,
			kind       = .Response,
			summary    = {status = row.status, content_length = u64(4) << 30},
			end_stream = true,
		}
		h2_client_head(&c, &x, event)
		if row.taken {
			testing.expectf(t, x._error == nil, "%s %d: %v", row.method, row.status, x._error)
			testing.expectf(t, x._head && x._input.end, "%s %d: the head was not taken", row.method, row.status)
			testing.expect_value(t, x._response.status, int(row.status))
			testing.expect_value(t, x._response.content_length, i64(4) << 30)
		} else {
			testing.expect_value(t, x._error, .Capacity)
			testing.expect_value(t, x._failure.http, http.HTTP_Error.Body_Oversized)
		}
	}
}

// A server that answers and then refuses did process the request: once a head,
// 1xx included, arrived, REFUSED_STREAM, the engine's Not_Processed_Event and
// the loss of the connection past a GOAWAY no longer say "not processed", so
// the unified client does not send the request again (RFC 9113 section 8.7).
@(test)
h2_client_failure_after_a_head_is_not_unprocessed :: proc(t: ^testing.T) {
	Event :: enum {
		Refused,
		Not_Processed,
		Closed,
	}
	for status in ([]u16{0, 103, 200}) {
		for event in Event {
			c := new(H2_Client)
			defer free(c)
			c._self = c
			c._config.max_informational = 4
			reap: [2]http2.Stream_Handle
			c._driver.reap = reap[:]
			x := new(H2_Exchange)
			defer free(x)
			x._self, x._client, x._handle = x, c, {stream_id = 3}
			x._method = "GET"
			x._allocator = context.allocator
			exchanges := []^H2_Exchange{x}
			c._exchanges = exchanges
			if status != 0 {
				h2_client_head(c, x, http2.Headers_Event{stream = x._handle, kind = .Response, summary = {status = status}})
				testing.expect(t, x._started, "a head did not start the response")
			}
			view: http2.Event_View
			switch event {
			case .Refused:
				view.payload = http2.Reset_Event{stream = x._handle, wire_stream_id = 3, code = .Refused_Stream, remote = true}
			case .Not_Processed:
				view.payload = http2.Not_Processed_Event{stream = x._handle, code = .Refused_Stream, reason = .Peer_Refused}
			case .Closed:
				c._goaway, c._goaway_last = true, 1
				h2_client_close_all(c)
			}
			if event != .Closed {
				_ = h2_client_event(c, view)
			}
			testing.expectf(t, x._error != nil, "status %d, %v: the exchange did not fail", status, event)
			testing.expectf(
				t,
				h2_exchange_not_processed(x) == (status == 0),
				"status %d, %v: not processed was %v",
				status,
				event,
				h2_exchange_not_processed(x),
			)
		}
	}
}

// h2_driver_shutdown leaves d.shutdown false when the engine refuses the
// GOAWAY (Limit_Exceeded while the server's SETTINGS are still being applied
// or the control pool is full, or an engine not ready yet), and
// h2_driver_finished waits for d.shutdown. The client asked once: a refused
// shutdown left the connection open with no deadline until the server closed
// it. The pass after a refusal asks again, for h2_client_shutdown and for the
// server's GOAWAY alike; only the first ask and the one that took are
// progress.
@(test)
h2_client_asks_for_a_refused_shutdown_again :: proc(t: ^testing.T) {
	for by_goaway in ([]bool{false, true}) {
		heap := runtime.heap_allocator()
		options := http2.Engine_Options {
			max_stream_capacity = 2,
			control_frame_bytes = 256,
			header_sections     = 4,
			enable_push         = false,
			promise_policy      = .Decline,
		}
		config := http2.Config {
			role                    = .Client,
			limits                  = H2_CLIENT_DEFAULT_LIMITS,
			initial_stream_capacity = 2,
		}
		c := new(H2_Client)
		defer free(c)
		c._self = c
		d := &c._driver
		assert(http2.connection_init(&d.engine, config, options, heap) == nil)
		defer assert(http2.connection_destroy(&d.engine) == nil)
		if by_goaway {
			c._goaway = true
		} else {
			c._closing = true
		}
		// The engine refuses: the first ask is progress, the next is not.
		testing.expect(t, h2_client_exchanges(c), "the first ask is progress")
		testing.expect(t, !d.shutdown, "refused")
		testing.expect(t, !h2_client_exchanges(c), "a refused ask again is no progress")
		testing.expect(t, !d.shutdown, "still refused")
		// The engine takes it: the pass asks again and the shutdown begins.
		d.engine_ready = true
		testing.expectf(t, h2_client_exchanges(c), "goaway %v: the ask that took is progress", by_goaway)
		testing.expectf(t, d.shutdown, "goaway %v: the shutdown was not asked for again", by_goaway)
		testing.expect(t, !h2_client_exchanges(c), "nothing more to do")
	}
}

// RFC 9113 section 8.1 names NO_ERROR for a server that stops the request
// body once its response is complete, but a server (or proxy) that cancels
// the upload sends CANCEL after END_STREAM too. Such a reset cannot take
// back a response that arrived whole: the exchange ends as complete with
// its buffered octets still readable (Go's transport keeps them), and the
// code stays in the failure for h2_exchange_peer_code. The same code before
// END_STREAM is a reset like any other (.Peer_Reset, the input dropped).
@(test)
h2_client_keeps_a_complete_response_reset_with_a_code :: proc(t: ^testing.T) {
	for ended in ([]bool{true, false}) {
		c := new(H2_Client)
		defer free(c)
		c._self = c
		reap: [2]http2.Stream_Handle
		c._driver.reap = reap[:]
		x := new(H2_Exchange)
		defer free(x)
		x._self, x._client, x._handle = x, c, {stream_id = 1}
		x._method = "POST"
		x._head, x._input.end = true, ended
		x._response.status = 413
		exchanges := []^H2_Exchange{x}
		c._exchanges = exchanges
		view := http2.Event_View {
			payload = http2.Reset_Event{stream = x._handle, wire_stream_id = 1, code = .Cancel, remote = true},
		}
		_ = h2_client_event(c, view)
		if ended {
			testing.expectf(t, x._error == nil, "a complete response was failed: %v", x._error)
			testing.expect(t, x._finished && x._closed, "the exchange did not end as complete")
			testing.expect_value(t, x._failure.peer_code, u32(http2.Error_Code.Cancel))
		} else {
			testing.expect_value(t, x._error, .Peer_Reset)
			testing.expect_value(t, x._failure.peer_code, u32(http2.Error_Code.Cancel))
		}
	}
}

// A Reset_Event the engine raised itself (remote false) is this side's
// refusal of the response, not the server's reset: a head over
// header_list_bytes or header_fields that the decoder dropped
// (ENHANCE_YOUR_CALM) fails .Capacity with Header_Oversized, as the HTTP/1.1
// client reports the same bound; a malformed head (PROTOCOL_ERROR) fails
// Protocol_Failed with the code as the engine's cause, as invalid peer data
// (docs/errors.md rows 7 and 19). Neither records a peer_code. The same codes
// from the server's RST_STREAM are .Peer_Reset with the code (row 11).
@(test)
h2_client_reports_its_own_reset_as_a_bound_or_invalid_data :: proc(t: ^testing.T) {
	for remote in ([]bool{false, true}) {
		for code in ([]http2.Error_Code{.Enhance_Your_Calm, .Protocol_Error}) {
			c := new(H2_Client)
			defer free(c)
			c._self = c
			reap: [2]http2.Stream_Handle
			c._driver.reap = reap[:]
			x := new(H2_Exchange)
			defer free(x)
			x._self, x._client, x._handle = x, c, {stream_id = 1}
			x._method = "GET"
			exchanges := []^H2_Exchange{x}
			c._exchanges = exchanges
			view := http2.Event_View {
				payload = http2.Reset_Event{stream = x._handle, wire_stream_id = 1, code = code, remote = remote},
			}
			_ = h2_client_event(c, view)
			switch {
			case remote:
				testing.expectf(t, x._error == .Peer_Reset, "%v from the peer: %v", code, x._error)
				testing.expect_value(t, x._failure.peer_code, u32(code))
			case code == .Enhance_Your_Calm:
				testing.expectf(t, x._error == .Capacity, "a local %v: %v", code, x._error)
				testing.expect_value(t, h2_exchange_failure(x), Error(HTTP_Error.Header_Oversized))
				testing.expect_value(t, x._failure.peer_code, u32(0))
			case:
				testing.expectf(t, x._error == protocol_failed(), "a local %v: %v", code, x._error)
				testing.expect_value(t, h2_exchange_failure(x), Error(H2_Error_Code.Protocol_Error))
				testing.expect_value(t, x._failure.peer_code, u32(0))
			}
		}
	}
}

// h2_client_sent_code is the code of the client's own GOAWAY: zero before
// the engine ended the connection, then the code of the GOAWAY it queued for
// the server's violation (a flood: ENHANCE_YOUR_CALM), while
// h2_client_failure says why as before and h2_client_peer_code stays the
// server's (zero: it sent none). A connection the engine ended on a local
// cause sent NO_ERROR: zero.
@(test)
h2_client_sent_code_is_the_code_of_its_own_goaway :: proc(t: ^testing.T) {
	for code in ([]http2.Error_Code{.Enhance_Your_Calm, .Protocol_Error, .No_Error}) {
		c := new(H2_Client)
		defer free(c)
		c._self = c
		testing.expect_value(t, h2_client_sent_code(c), u32(0))
		failure_before := h2_client_failure(c)
		testing.expect_value(t, failure_before, nil)
		view := http2.Event_View {
			payload = http2.Terminal_Event{error = code, code = code},
		}
		_ = h2_client_event(c, view)
		testing.expect_value(t, h2_client_sent_code(c), u32(code))
		testing.expect_value(t, h2_client_peer_code(c), u32(0))
		testing.expect(t, c._driver.failed, "the engine's end failed the connection")
		testing.expect_value(t, c._failure.engine, http2.Error(code))
	}
	invalid: H2_Client
	testing.expect_value(t, h2_client_sent_code(&invalid), u32(0))
}

@(test)
h2_exchange_detail_of_nothing_is_the_zero_record :: proc(t: ^testing.T) {
	detail := h2_exchange_detail(nil, "t")
	testing.expect_value(t, detail.error, nil)
	testing.expect_value(t, detail.peer_code, u32(0))
	testing.expect(t, !detail.not_processed)
	testing.expect_value(t, h2_failure_cause(detail), nil)
	testing.expect_value(t, h2_exchange_failure(nil), nil)
	testing.expect_value(t, h2_exchange_peer_code(nil), u32(0))
	testing.expect(t, !h2_exchange_not_processed(nil))
}

// A request head past the server's SETTINGS_MAX_HEADER_LIST_SIZE (1024 octets
// here, the head about 2050) can never be sent on this connection:
// h2_client_open fails it with .Capacity at once, also while another exchange
// is open, where a refusal for room waits (.Pending) for that exchange to end.
// The same head within the limit opens a stream.
@(test)
h2_client_open_fails_a_head_over_the_servers_list_size :: proc(t: ^testing.T) {
	heap := runtime.heap_allocator()
	c := new(H2_Client, heap)
	defer free(c, heap)
	c._self = c
	c._ready = true
	d := &c._driver
	d.limits = H2_CLIENT_DEFAULT_LIMITS
	config := http2.Config {
		role                    = .Client,
		limits                  = d.limits,
		initial_stream_capacity = 2,
	}
	options := http2.Engine_Options {
		max_stream_capacity = 2,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
	}
	assert(http2.connection_init(&d.engine, config, options, heap) == nil)
	defer assert(http2.connection_destroy(&d.engine) == nil)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	h2_pool_frame(&wire, 4, 0, 0, []u8{0, 6, 0, 0, 0x04, 0})
	fed := http2.connection_feed(&d.engine, wire[:], 1 << 20)
	assert(fed.error == nil && fed.consumed == len(wire))
	for {
		view, ok := http2.connection_poll(&d.engine)
		if !ok {
			break
		}
		assert(http2.connection_event_release(&d.engine, view.token) == nil)
	}

	occupant: H2_Exchange
	exchanges := []^H2_Exchange{&occupant, nil}
	c._exchanges = exchanges
	value: [2000]u8
	for &b in value {
		b = 'v'
	}
	fields := [5]hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "a", false},
		{":path", "/", false},
		{"x-big", string(value[:]), false},
	}
	x: H2_Exchange
	testing.expect_value(t, h2_client_open(c, &x, fields[:], true, "GET", {}), Error(.Capacity))
	testing.expect(t, !c._open_blocked, "the open waits for room")
	testing.expect(t, exchanges[1] == nil, "the exchange was registered")
	fields[4].value = "v"
	testing.expect_value(t, h2_client_open(c, &x, fields[:], true, "GET", {}), nil)
	testing.expect(t, exchanges[1] == &x, "the exchange was not registered")
}
