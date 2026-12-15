package async

// The HTTP/2 client facade: one HTTP/2 connection over a Stream (transport.odin)
// carrying any number of exchanges, driven by the task that owns the Stream.
// The connection core (engine, ingress, event pump, tunnels, flush, reaping,
// writes and waits) is H2_Driver, shared with the server (http2_server.odin);
// this file adds the client role: requests, pushed request bodies, response
// heads, bodies and trailers, and extended CONNECT tunnels (RFC 8441).
//
// Limits, request mapping, body send, event dispatch, header copy, error
// mapping and stream reaping follow surf's blocking HTTP/2 client, but not its
// drive loop: nothing here blocks; every call returns .Pending instead, and the connection task is
// woken by the Stream, a deadline or the connection's signal.
//
// Lifetime, for one connection:
//
// - The task that owns the Stream calls h2_client_begin once the Stream is open
//   (dial_finish returned .None: TLS with ALPN "h2", or TCP with prior
//   knowledge). Exchanges may begin at once.
// - Every h2_ call on the client, its exchanges and its tunnels runs on that
//   task. In each resume make the h2_ calls first, then return
//   h2_client_resume(c). The first h2_ call of a resume drives the Stream.
//   Other threads reach the connection only by waking the task.
// - h2_client_resume returns .Yield when it changed an exchange the caller has
//   not seen yet (a head, body bytes, room for a request chunk, the end, a
//   failure), so the caller's next resume looks again.
// - on_cancel returns h2_client_cancel(c); on_done calls h2_client_destroy(c),
//   then stream_destroy. Never copy or move an H2_Client or an H2_Exchange
//   between its begin and its destroy.

import "core:mem"
import "core:time"
import http "http"
import hpack "http/hpack"
import http2 "http/v2"
import owned "owned"

// The limits h2_client_begin uses when H2_Client_Config.limits is nil: surf's
// h2_engine_open (src/http2.odin:659-685) on http2.DEFAULT_LIMITS, with its
// default of eight streams (109-111). A client receives no PUSH_PROMISE
// (reserved_streams 0). Its receive budget is 16 MiB per connection (the
// connection window, fixed, and so the most response body it holds unread);
// a stream starts with a 64 KiB window and grows to 4 MiB while it is
// read (Go's transport grants 4 MiB per stream, and 1 GiB per connection).
H2_CLIENT_DEFAULT_LIMITS :: H2_Limits {
	frame_payload_bytes  = 16384,
	streams              = 8,
	reserved_streams     = 0,
	header_block_bytes   = 65536,
	header_list_bytes    = 65536,
	header_fields        = 128,
	hpack_table_bytes    = 4096,
	retained_body_bytes  = 16777216,
	body_chunks          = 64,
	events               = 32,
	control_frames       = 32,
	pending_settings     = 16,
	pending_pings        = 16,
	continuation_frames  = 32,
	work_per_feed        = 8192,
	unproductive_frames  = 256,
	unproductive_refund  = 4,
	receive_window_bytes = 16777216,
	stream_receive_window_max_bytes = 4194304,
}

// Bounds the GOAWAY flush when the client closes, and a write the Stream takes
// nothing of.
H2_CLIENT_CLOSE_TIMEOUT :: 10 * time.Second
// The longest scheme, authority and path h2_tunnel_open takes.
H2_CLIENT_URL_BYTES :: 2048

// Settings for one HTTP/2 client connection. Zero values select the defaults
// named.
H2_Client_Config :: struct {
	// The engine's limits, taken whole. Zero is H2_CLIENT_DEFAULT_LIMITS.
	limits:                  H2_Limits,
	// The budget scope the connection charges, the parent of its own child
	// with connection_limits (docs/configs.md section 2). Zero limits open no
	// child: the engine charges scope. A managed scope lowers limits.streams to
	// the stream limit that applies. Borrowed: it must outlive
	// h2_client_destroy. Zero is unmanaged.
	scope:                   Budget_Scope,
	connection_limits:       Budget_Limits,
	// Bytes read from the Stream before the engine takes them. Zero is
	// H2_DEFAULT_INGRESS.
	ingress_bytes:           int,
	// Fail the connection with SETTINGS_TIMEOUT when the server has not
	// acknowledged the client's SETTINGS after this long. Also the frame-read
	// bound: a frame (other than a DATA payload) or a header block with its
	// CONTINUATIONs that the server began must all arrive within it, or the
	// connection fails with .Deadline_Exceeded. Zero is H2_DEFAULT_SETTINGS_TIMEOUT.
	settings_timeout:        time.Duration,
	// The most response body bytes one exchange takes, as received (encoded),
	// at most HTTP_MAX_BODY_SIZE. A larger content-length on a response that
	// carries content, or more bytes, fails the exchange with .Capacity and
	// resets its stream; a HEAD, 204 or 304 response names its
	// representation's length and carries none, so any value passes. Zero
	// is HTTP_DEFAULT_MAX_BODY_SIZE.
	max_response_body_bytes: i64,
	// The body once decoded, at most HTTP_MAX_BODY_SIZE; over it
	// h2_exchange_read fails with .Capacity (decode = .Decoded_Limit). Zero is
	// max_response_body_bytes.
	max_decoded_bytes:       i64,
	// The most 1xx heads one exchange skips before failing. Zero is
	// H2_DEFAULT_INFORMATIONAL, as surf does.
	max_informational:       int,
	// Bounds the silence of a response body once its head arrived: a body
	// read (h2_exchange_read) that finds nothing starts the timer, and every
	// DATA octet the stream receives stops it. Only time the exchange waits
	// on the server counts: while the server has no window left on the
	// stream or the connection (the application holds unread bytes) the
	// timer starts over. On expiry the exchange fails with
	// .Deadline_Exceeded and its stream is reset (CANCEL). Zero is
	// CLIENT_DEFAULT_BODY_IDLE_TIMEOUT; CLIENT_BODY_IDLE_OFF turns it off;
	// any other negative value is .Invalid_Config.
	body_idle_timeout:       time.Duration,
	// Content codings the client decodes. Not empty: a request without an
	// accept-encoding field gets one listing them, and a response whose one
	// content-encoding field is one of them is decoded by h2_exchange_read
	// (H2_Response.coding says which). A request with its own accept-encoding
	// decodes nothing.
	decode:            bit_set[Coding],
	// Allocates the engine, the buffers and the exchanges' heads and trailers.
	// Zero is context.allocator at h2_client_begin.
	allocator:         mem.Allocator,
}

// One HTTP/2 client connection. Never copy or move it after h2_client_begin.
H2_Client :: struct {
	_driver:       H2_Driver,
	_self:         ^H2_Client,
	_config:       H2_Client_Config,
	_exchanges:    []^H2_Exchange,
	// request_fields' output, copied into the driver's field scratch.
	_headers:      []http.Header,
	// h2_tunnel_open's URL.
	_url:          []u8,
	_accept:       string,
	// The server's SETTINGS_MAX_CONCURRENT_STREAMS, once it sent one.
	_peer_streams: Maybe(u32),
	_failure:      H2_Failure_Detail,
	_drain:        Deadline,
	// The server's first SETTINGS arrived.
	_ready:        bool,
	// The server sent GOAWAY: no new exchange. _goaway_last is the lowest
	// last stream identifier its GOAWAY frames named.
	_goaway:       bool,
	_goaway_last:  u32,
	// The last GOAWAY's debug data, cut to http2.GOAWAY_DEBUG_BYTES.
	_goaway_debug: [http2.GOAWAY_DEBUG_BYTES]u8,
	// The HTTP/2 error code of this client's own GOAWAY, when its engine
	// ended the connection (http2.Terminal_Event.code, or
	// connection_terminal_code at the close); zero when it queued none or a
	// graceful one (h2_client_sent_code). The connection's, so not in
	// H2_Failure_Detail, which each exchange copies.
	_sent_code:    u32,
	// h2_client_shutdown was called; a pass has asked the engine for the
	// GOAWAY (h2_client_exchanges asks again while it is refused).
	_closing:      bool,
	_close_seen:   bool,
	// stream_drive ran in this resume.
	_driven:       bool,
	// A tunnel changed, or an exchange slot opened.
	_changed:      bool,
	// h2_exchange_begin or h2_tunnel_open returned .Pending: the next resume
	// that moves anything yields, so the caller retries.
	_open_blocked: bool,
}

// What ended an HTTP/2 exchange or connection (docs/errors.md, section 2), as
// the handles keep it: h2_failure_cause reads the cause out of it, and the
// peer's code and not_processed have accessors of their own.
H2_Failure_Detail :: struct {
	// The terminal Error, the one the handle's calls return.
	error:         Error,
	// The HTTP-level reason: Too_Many_Informational, Invalid_Status,
	// Body_Oversized, Conflicting_Framing, Content_Decoding_Failed, IO_Failed
	// for a reset or a lost connection, or the mem.Allocator_Error of an
	// allocation that failed.
	http:          http.Error,
	// The body decoder's error when decoding failed.
	decode:        Coding_Decode_Error,
	// The engine's terminal error, when the connection failed, or the
	// H2_Error_Code of its own RST_STREAM of this stream (a malformed
	// response head: PROTOCOL_ERROR).
	engine:        http2.Error,
	// The HTTP/2 error code of the server's RST_STREAM or GOAWAY.
	peer_code:     u32,
	// The first 256 octets of the server's GOAWAY debug data, for logs
	// (RFC 9113 section 6.8); it points into H2_Client._goaway_debug.
	peer_debug:    []u8,
	// The server did not process the request (GOAWAY below its id, or
	// REFUSED_STREAM): it may be retried on another connection.
	not_processed: bool,
	// The budget's refusal when error is a .Capacity it caused.
	budget:        Budget_Scope_Error,
}

// The most specific cause of an HTTP/2 failure: the budget's refusal behind a
// .Capacity, the body decoder's error, the engine's (its own refusal, or the
// H2_Error_Code of the peer's violation), the HTTP-level reason, else the
// Error the handle's calls return. The HTTP-level IO_Failed and
// Deadline_Failed only repeat that Error. nil while it has not failed.
h2_failure_cause :: proc(f: H2_Failure_Detail) -> Error {
	if f.error == nil {
		return nil
	}

	if f.budget != .None {
		return f.budget
	}

	if f.decode != .None {
		return f.decode
	}

	if f.engine != nil {
		return http2_cause(f.engine)
	}

	if f.http != nil && f.http != .IO_Failed && f.http != .Deadline_Failed {
		return http_cause(f.http)
	}

	return f.error
}

// A response head. headers (lowercase, without pseudo-headers) live until
// h2_exchange_destroy.
H2_Response :: struct {
	status:         int,
	headers:        []http.Header,
	// From content-length, or -1 without one or when the body is decoded.
	content_length: i64,
	// The coding h2_exchange_read decodes (H2_Client_Config.decode), or
	// .Identity when the body arrives as sent.
	coding:         Coding,
}

// One request and its response on an H2_Client. Caller memory: zero it before
// h2_exchange_begin or h2_tunnel_open, and never move it until
// h2_exchange_destroy.
H2_Exchange :: struct {
	_self:            ^H2_Exchange,
	_client:          ^H2_Client,
	_allocator:       mem.Allocator,
	_handle:          http2.Stream_Handle,
	// :method, for the response body rules (HEAD has none).
	_method:          string,
	_deadline:        Deadline,
	// _deadline bounds the exchange only until the final head arrived (the
	// unified client's default).
	_deadline_head:   bool,
	// The body idle timer (H2_Client_Config.body_idle_timeout, Idle_Clock):
	// armed by a body read that found nothing, stopped once DATA arrived.
	_idle:            Idle_Clock,
	_input:           H2_Input,
	_response:        H2_Response,
	_header_storage:  []u8,
	_trailers:        []http.Header,
	_trailer_storage: []u8,
	_tunnel:          ^H2_Tunnel_State,
	_decoder:         Body_Decoder,
	// Response body bytes received, before decoding.
	_received:        u64,
	_informational:   int,
	// Sticky: what every call returns once the exchange failed.
	_error:           Error,
	_failure:         H2_Failure_Detail,
	// What the caller saw at the start of the resume.
	_seen:            H2_Exchange_Readiness,
	_head:            bool,
	// The request's END_STREAM is queued.
	_finished:        bool,
	// Request body octets still to come before content_length is reached,
	// -1 when the length is unknown. The DATA that reaches it carries
	// END_STREAM (_length_ended), so no empty DATA frame follows.
	_body_left:       i64,
	_length_ended:    bool,
	_reset_sent:      bool,
	// The stream ended on the wire (both sides, a reset, or the connection).
	_closed:          bool,
	_on_wire:         bool,
	_started:         bool,
	_decoding:        bool,
	// The request carried its own accept-encoding: nothing is decoded.
	_decode_off:      bool,
	_decode_done:     bool,
	// A coded body octet reached the decoder: a coded body that ends before
	// its first octet is an empty body, not a truncated one.
	_coded_seen:      bool,
}

H2_Exchange_Readiness :: struct {
	bytes, informational:                      int,
	error:                                     Error,
	end, head, trailers, writable, closed:     bool,
}

// Starts HTTP/2 on stream: queues the connection preface and SETTINGS. task
// runs this call and owns stream, which is open: TLS with ALPN "h2" (a TLS
// Stream that negotiated anything else is .Unsupported_Operation), or TCP for
// cleartext with prior knowledge. Exchanges may begin at once; they do not
// wait for the server's SETTINGS. On error nothing was kept and the Stream is
// still the caller's.
h2_client_begin :: proc(
	c: ^H2_Client,
	task: ^Task,
	stream: ^Stream,
	config: H2_Client_Config,
) -> Error {
	if c == nil || task == nil || task.runtime == nil || stream == nil {
		return General_Error.Invalid_Config
	}

	if c._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	if !stream_valid(stream) || stream._handed {
		return .Not_Initialized
	}

	if stream._task != task {
		return .Wrong_Task
	}

	if stream.kind == .TLS_Server {
		return General_Error.Invalid_Config
	}

	if stream._phase != .Open {
		return stream_phase_error(stream)
	}

	if stream.kind == .TLS_Client && stream.protocol != ALPN_H2 {
		return .Unsupported_Operation
	}

	settings, limits, valid := h2_client_config_resolve(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	c^ = {}
	allocator := settings.allocator
	slots := max(2, 2 * limits.streams)
	exchanges, allocation := make([]^H2_Exchange, slots, allocator)

	if allocation != nil {
		return allocation
	}

	headers, failure := make([]http.Header, limits.header_fields + 2, allocator)

	if failure != nil {
		delete(exchanges, allocator)
		return failure
	}

	url, unmade := make([]u8, H2_CLIENT_URL_BYTES, allocator)

	if unmade != nil {
		delete(headers, allocator)
		delete(exchanges, allocator)
		return unmade
	}

	capacity := max(limits.streams, 4)
	options := http2.Engine_Options {
		max_stream_capacity = capacity,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
	}

	driver := H2_Driver_Config {
		role             = .Client,
		limits           = limits,
		options          = options,
		scope            = settings.scope,
		scope_limits     = settings.connection_limits,
		ingress_bytes    = settings.ingress_bytes,
		settings_timeout = settings.settings_timeout,
		close_timeout    = H2_CLIENT_CLOSE_TIMEOUT,
		tunnels          = slots,
		allocator        = allocator,
	}

	hooks := H2_Driver_Hooks {
		owner   = c,
		event   = h2_client_event,
		tunnel  = h2_client_tunnel_changed,
		streams = h2_client_has_streams,
	}

	if error := h2_driver_init(&c._driver, task, stream, driver, hooks); error != nil {
		delete(url, allocator)
		delete(headers, allocator)
		delete(exchanges, allocator)
		c^ = {}
		return error
	}

	c._self = c
	c._config = settings
	c._exchanges = exchanges
	c._headers = headers
	c._url = url
	c._accept = h2_accept_encoding(settings.decode)

	return {}
}

// One resume of the connection task: drives the Stream, reads and feeds the
// engine, dispatches its events to the exchanges, steps attached tunnels,
// flushes, reaps and writes until the Stream would block, then arms the read
// and write waits and the earliest deadline. Return its result from the
// task's resume, after the resume's h2_ calls.
//
// .Yield: an exchange changed (or a tunnel without a step did), or there is
// more work; look at the exchanges again. .Done comes only after the
// connection closed (h2_client_shutdown, the server's GOAWAY or a failure), the
// Stream is quiescent and every exchange was destroyed; then call
// h2_client_destroy (from on_done).
h2_client_resume :: proc(c: ^H2_Client) -> Resume_Result {
	if !h2_client_valid(c) {
		return .Done
	}

	if !owner_resume(c._driver.task, "h2_client_resume") {
		return .Done
	}

	d := &c._driver
	h2_client_enter(c)
	defer c._driven = false
	d.yield = false
	before := h2_client_can_open_now(c)

	for x in c._exchanges {
		if x != nil {
			x._seen = h2_exchange_readiness(c, x)
		}
	}

	progressed, moved := false, false

	engine_only := false

	for _ in 0 ..< H2_PASSES {
		d.fed_yield, d.engine_more = false, false
		progressed = h2_client_pass(c)
		progressed = h2_driver_more(d, progressed, &engine_only)
		moved = moved || progressed
		if d.closing {
			if result, finished := h2_client_close_step(c); finished {
				return result
			}

			progressed = false
			break
		}

		if !progressed || d.yield {
			break
		}
	}

	if progressed {
		d.yield = true
	}

	changed := c._changed || h2_client_can_open_now(c) != before
	c._changed = false
	if c._open_blocked && moved {
		c._open_blocked = false
		changed = true
	}

	for x in c._exchanges {
		if x != nil && h2_exchange_readiness(c, x) != x._seen {
			changed = true
		}
	}

	if d.yield || changed {
		return .Yield
	}

	if d.closing {
		return h2_driver_wait_closing(d, h2_client_next_deadline(c))
	}

	return h2_driver_wait(d, h2_client_next_deadline(c))
}

// The task's on_cancel: aborts the Stream and the engine, fails every open
// exchange with .Host_Cancelled and drives the Stream until it is quiescent.
// Return its result from on_cancel; exchanges the caller did not destroy are
// detached by h2_client_destroy.
h2_client_cancel :: proc(c: ^H2_Client) -> Resume_Result {
	if !h2_client_valid(c) {
		return .Done
	}

	if !owner_resume(c._driver.task, "h2_client_cancel") {
		return .Done
	}

	d := &c._driver
	_ = stream_drive(d.stream)

	if !d.aborted {
		d.aborted, d.closing = true, true
		d.peer_gone = true
		h2_driver_record(d, .Host_Cancelled)
		stream_abort(d.stream)
		d.stream_closed = true
		for x in c._exchanges {
			if x != nil && !x._closed {
				h2_exchange_fail(x, .Host_Cancelled, {}, false)
			}
		}

		if d.engine_ready {
			_ = http2.connection_abort(&d.engine, http2.HTTP2_Error.Closed)
		}
	}

	return stream_teardown(d.stream)
}

// Releases everything the client holds: the engine, buffers and the wake
// signal. Exchanges still registered are detached: their unread body is
// dropped, their tunnels closed, and every call on them returns .Handle_Closed until
// h2_exchange_destroy frees their heads. Call it from the task's on_done,
// before stream_destroy. The client is zero after it.
h2_client_destroy :: proc(c: ^H2_Client) {
	if c == nil || c._self != c {
		return
	}

	if !owner_or_idle(c._driver.task, "h2_client_destroy") {
		return
	}

	d := &c._driver

	for &x in c._exchanges {
		if x == nil {
			continue
		}

		h2_input_discard(d, &x._input)
		if x._tunnel != nil {
			h2_tunnel_release(d, x._tunnel)
			x._tunnel = nil
		}

		if x._error == nil && !x._closed {
			x._error = .Handle_Closed
		}

		x._closed = true
		x._client = nil
		x = nil
	}

	allocator := c._config.allocator
	h2_driver_destroy(d)
	delete(c._exchanges, allocator)
	delete(c._headers, allocator)
	delete(c._url, allocator)
	c^ = {}
}

// Shuts the connection down gracefully: the client sends GOAWAY, takes no new
// exchange (h2_exchange_begin is .Handle_Closed); open exchanges go on until deadline,
// when the ones still open are reset and fail with .Deadline_Exceeded. A zero deadline
// waits until they end. The connection closes once none is open.
h2_client_shutdown :: proc(c: ^H2_Client, deadline: Deadline) -> Error {
	if !h2_client_valid(c) {
		return .Not_Initialized
	}

	if !is_current_task(c._driver.task) {
		return .Wrong_Task
	}

	h2_client_enter(c)
	if !c._closing {
		c._closing = true
		c._drain = deadline
	}

	return {}
}

// True when h2_exchange_begin would open a stream now: the connection is open,
// no GOAWAY arrived or was sent, and fewer exchanges are open than the local
// and the server's stream limits allow. For a pool's reuse decision.
h2_client_can_open :: proc(c: ^H2_Client) -> bool {
	if !h2_client_valid(c) || !owner_or_idle(c._driver.task, "h2_client_can_open") {
		return false
	}

	return h2_client_can_open_now(c)
}

// What ended the connection, once it failed or closed, its most specific
// cause: the engine's error (an H2_Error_Code for the server's violation),
// else its Error (the Stream's, a timeout, .EOF after the server's
// GOAWAY). nil while it runs; valid until h2_client_destroy. The GOAWAY's code
// is h2_client_peer_code.
h2_client_failure :: proc(c: ^H2_Client) -> Error {
	if !h2_client_valid(c) {
		return nil
	}

	if !owner_or_idle(c._driver.task, "h2_client_failure") {
		return nil
	}

	failure := c._failure
	failure.error = c._driver.error
	if failure.error == nil && c._goaway && c._driver.closing {
		// The connection ended after the server's GOAWAY, with no error of
		// its own: the peer ended it (docs/errors.md row 12), whatever the
		// GOAWAY's code. While requests drain it is still zero.
		failure.error = .EOF
	}

	if c._driver.transport_failed && failure.http == nil {
		failure.http = .IO_Failed
	}

	return h2_failure_cause(failure)
}

// The code of the server's GOAWAY (an H2_Error_Code; NO_ERROR for a graceful
// one), zero before it sent one. Valid until h2_client_destroy.
h2_client_peer_code :: proc(c: ^H2_Client) -> u32 {
	if !h2_client_valid(c) || !owner_or_idle(c._driver.task, "h2_client_peer_code") {
		return 0
	}

	return c._failure.peer_code
}

// The code of this client's own GOAWAY, the one its engine queued when it ended
// the connection for the server's violation (an H2_Error_Code, such as
// ENHANCE_YOUR_CALM for a flood, RFC 9113 section 10.5); zero when it queued
// none, or a graceful NO_ERROR. h2_client_failure says why the connection
// ended as an Error; this is the code the client queued in its GOAWAY, which
// may not have reached the server when the transport failed or the
// connection was aborted. Valid until h2_client_destroy.
h2_client_sent_code :: proc(c: ^H2_Client) -> u32 {
	if !h2_client_valid(c) || !owner_or_idle(c._driver.task, "h2_client_sent_code") {
		return 0
	}

	return c._sent_code
}

// The debug data of the server's GOAWAY, its first 256 octets, for logs: RFC
// 9113 section 6.8 gives it no meaning and says it may hold sensitive data.
// Empty before a GOAWAY or when it carried none. Valid until the next GOAWAY
// or h2_client_destroy.
h2_client_peer_debug :: proc(c: ^H2_Client) -> []u8 {
	if !h2_client_valid(c) || !owner_or_idle(c._driver.task, "h2_client_peer_debug") {
		return nil
	}

	return c._failure.peer_debug
}

// Opens a request stream for request on c and sends its head (http.request_fields;
// authorization, proxy-authorization, cookie and set-cookie are never indexed).
// x is the caller's zeroed exchange. request.body and request.trailers must be
// empty: the body is pushed with h2_exchange_write and h2_exchange_finish.
// content_length is the body's length, -1 when unknown; GET and HEAD, and a
// content_length of 0, end the stream with the head. A nonzero deadline
// resets the exchange and fails it with .Deadline_Exceeded when it is not complete by
// then. The request is borrowed only during the call.
//
// .Pending: the stream limit is reached while other exchanges are open; the
// client yields when one ends. .Capacity: no exchange is open and none can be.
// .Handle_Closed: h2_client_shutdown was called;
// .EOF: the server sent GOAWAY; the connection's Error once it
// failed. .Invalid_Config: the request does not map to HTTP/2 fields, its
// fields do not fit (h2_exchange_failure's http is .Header_Limit), or its URL
// is ws or wss (http.url_is_websocket; h2_exchange_failure's http is
// .Invalid_URL then).
h2_exchange_begin :: proc(
	c: ^H2_Client,
	x: ^H2_Exchange,
	request: ^http.Request,
	content_length: i64 = -1,
	deadline: Deadline = {},
) -> Error {
	if x == nil || request == nil {
		return General_Error.Invalid_Config
	}

	if !h2_client_valid(c) {
		return .Not_Initialized
	}

	if !is_current_task(c._driver.task) {
		return .Wrong_Task
	}

	if x._self == x {
		return General_Error.Already_Initialized
	}

	h2_client_enter(c)
	if len(request.body) > 0 || len(request.trailers) > 0 {
		return General_Error.Invalid_Config
	}

	if url, parsed := http.url_parse(request.url); parsed == nil && http.url_is_websocket(url) {
		// A WebSocket URL parses, but it is not an HTTP request; the begin
		// keeps the failure for h2_exchange_failure.
		x._error = General_Error.Invalid_Config
		x._failure = { http = .Invalid_URL }
		return x._error
	}

	if !h2_client_open_allowed(c) {
		return h2_client_closed_error(c)
	}

	d := &c._driver
	// A caller's accept-encoding is sent as given and turns decoding off for
	// the exchange; a Range request offers no coding.
	caller_accept, ranged := http.request_coding_fields(request.headers)
	accept := h2_request_accept(ranged, c._accept)
	count, mapped := h2_client_fields(
		d.fields,
		d.names,
		c._headers,
		request^,
		content_length,
		"",
		accept,
	)

	if mapped != nil {
		x._error = h2_fields_error(mapped)
		x._failure = { http = mapped }
		return x._error
	}

	end_stream := content_length == 0 || !http.request_body_allowed(request.method)
	opened := h2_client_open(
		c,
		x,
		d.fields[:count],
		end_stream,
		http.method_text(request.method),
		deadline,
	)

	if opened == nil {
		x._body_left = content_length if content_length > 0 && !end_stream else -1
		x._decode_off = caller_accept
	}

	return opened
}

// Sends a prefix of data as one DATA frame, at most the frame payload size
// (16 KiB by default), and returns its length. One chunk is outstanding at a
// time: .Pending until the previous one left (the client yields then).
// .Wrong_Phase after h2_exchange_finish, once content_length was sent, or on
// a tunnel's exchange (write the tunnel); .Invalid_Config for data longer
// than what is left of content_length, nothing sent (the engine refuses the
// frame before it is queued, as the HTTP/1.1 exchange refuses the write);
// .EOF once the response ended first; .Handle_Closed once the stream closed;
// the exchange's error after it failed.
h2_exchange_write :: proc(x: ^H2_Exchange, data: []u8) -> (int, Error) {
	c, error := h2_exchange_client(x)

	if error != nil {
		return 0, error
	}

	if x._error != nil {
		return 0, x._error
	}

	if x._tunnel != nil || x._finished {
		return 0, .Wrong_Phase
	}

	if x._input.end {
		return 0, .EOF
	}

	if x._closed {
		return 0, .Handle_Closed
	}

	if len(data) == 0 {
		return 0, {}
	}

	d := &c._driver
	output, ok := http2.connection_stream_output(&d.engine, x._handle)

	if !ok {
		return 0, .Handle_Closed
	}

	if !h2_output_writable(output) {
		return 0, .Pending
	}

	amount := min(len(data), d.limits.frame_payload_bytes)
	chunk, copied := owned.copy_bounded(data[:amount], amount, d.allocator)

	if copied != nil {
		cause, _ := copied.(mem.Allocator_Error)

		return 0, cause if cause != nil else mem.Allocator_Error.Out_Of_Memory
	}

	// The chunk that reaches content_length ends the stream (RFC 9113
	// section 8.1), as Go's transport does: no empty DATA frame follows.
	last := x._body_left >= 0 && i64(amount) == x._body_left
	sent := http2.connection_send_data(&d.engine, x._handle, &chunk, last)

	if sent != nil {
		owned.destroy(&chunk)
		if sent == http2.HTTP2_Error.Limit_Exceeded {
			return 0, .Pending
		}

		return 0, h2_engine_error(sent)
	}

	if x._body_left >= 0 {
		x._body_left = max(x._body_left - i64(amount), 0)
	}

	if last {
		x._finished, x._length_ended = true, true
	}

	return amount, {}
}

// Ends the request body: trailers as a final HEADERS with END_STREAM (names
// lowercased, values without the SP and HTAB at either end, the fields HTTP/2
// forbids dropped), or an empty DATA with
// END_STREAM. .Pending until the last chunk left: h2_client_resume sends it,
// so call again on a later resume. A request that already ended is not an
// error. A body of known length ends with the h2_exchange_write that reaches
// content_length, its last DATA carrying END_STREAM; trailers after it are
// .Unsupported_Operation, as after an HTTP/1.1 body of known length: send a
// body with trailers with content_length -1. A field that may not be a
// trailer (http.trailer_field_forbidden, as on HTTP/1.1 and HTTP/3) is
// .Reserved_Header.
h2_exchange_finish :: proc(x: ^H2_Exchange, trailers: []http.Header = nil) -> Error {
	c, error := h2_exchange_client(x)

	if error != nil {
		return error
	}

	if x._error != nil {
		return x._error
	}

	if x._tunnel != nil {
		return .Wrong_Phase
	}

	if x._finished {
		if x._length_ended && len(trailers) > 0 {
			return .Unsupported_Operation
		}

		return {}
	}

	if x._closed {
		return .Handle_Closed
	}

	for field in trailers {
		if http.trailer_field_forbidden(field.name) {
			// RFC 9110 section 6.5.1, the rule HTTP/1.1 and HTTP/3 share.
			return http.HTTP_Error.Reserved_Header
		}
	}

	if sent := h2_exchange_end(c, x, trailers); sent != nil {
		return sent
	}

	return {}
}

// The response head once it arrived, skipping up to max_informational 1xx
// heads. .Pending before it; the exchange's error when it failed first.
h2_exchange_head :: proc(x: ^H2_Exchange) -> (H2_Response, Error) {
	_, error := h2_exchange_client(x)

	if error != nil {
		return {}, error
	}

	if x._head {
		return x._response, {}
	}

	if x._error != nil {
		return {}, x._error
	}

	if x._closed {
		return {}, .Handle_Closed
	}

	return {}, .Pending
}

// Reads response body bytes into buffer and returns their count, handing the
// server flow-control credit for the bytes taken. With a coding to decode,
// the bytes are decoded. .Pending: nothing yet (the client yields when bytes
// arrive). .EOF: the body ended. .Handle_Closed: the stream closed before
// it did. A 2xx tunnel's exchange is .Wrong_Phase: read the tunnel.
h2_exchange_read :: proc(x: ^H2_Exchange, buffer: []u8) -> (int, Error) {
	c, error := h2_exchange_client(x)

	if error != nil {
		return 0, error
	}

	if x._tunnel != nil && !x._tunnel.refused {
		return 0, .Wrong_Phase
	}

	if x._error != nil {
		return 0, x._error
	}

	if !x._head {
		if x._closed {
			return 0, .Handle_Closed
		}

		return 0, .Pending
	}

	d := &c._driver

	if x._decoding {
		n, read := h2_exchange_decode(x, d, buffer)

		if read == .Pending {
			h2_exchange_idle_arm(c, x)
		}

		return n, read
	}

	n := h2_input_read(d, &x._input, buffer)

	if n > 0 {
		return n, {}
	}

	if len(buffer) == 0 && h2_input_bytes(d, &x._input) > 0 {
		return 0, {}
	}

	if x._input.end && h2_input_bytes(d, &x._input) == 0 {
		return 0, .EOF
	}

	if x._closed {
		return 0, .Handle_Closed
	}

	h2_exchange_idle_arm(c, x)

	return 0, .Pending
}

// A body read found nothing: the body idle timer starts, unless it runs.
h2_exchange_idle_arm :: proc(c: ^H2_Client, x: ^H2_Exchange) {
	if !x._idle.armed && c._config.body_idle_timeout > 0 && !x._input.end {
		idle_clock_arm(&x._idle, c._driver.runtime, c._config.body_idle_timeout)
	}
}

// The body idle timer at a pass: false once it expired with the server
// free to send. While the server has no window left on the stream or the
// connection, the wait is the application's (it holds unread bytes), so the
// timer starts over.
h2_exchange_idle_check :: proc(c: ^H2_Client, x: ^H2_Exchange) -> bool {
	d := &c._driver

	if !x._idle.armed || x._input.end || !idle_clock_expired(&x._idle, d.runtime) {
		return true
	}

	if receive, ok := http2.connection_stream_receive(&d.engine, x._input.handle);
	   ok && (receive.window <= 0 || receive.connection_window <= 0) {
		idle_clock_stop(&x._idle)
		idle_clock_arm(&x._idle, d.runtime, c._config.body_idle_timeout)
		return true
	}

	return false
}

// The response trailers once they arrived, nil before or without any. They
// live until h2_exchange_destroy.
h2_exchange_trailers :: proc(x: ^H2_Exchange) -> []http.Header {
	if !h2_exchange_owner_or_idle(x, "h2_exchange_trailers") {
		return nil
	}

	if _, error := h2_exchange_client(x); error != nil {
		return nil
	}

	return x._trailers
}

// Abandons the exchange: resets its stream with CANCEL unless it already
// ended, drops unread input and fails later calls with .Host_Cancelled. Destroy it
// afterwards as usual.
h2_exchange_cancel :: proc(x: ^H2_Exchange) {
	if !h2_exchange_owner_or_idle(x, "h2_exchange_cancel") {
		return
	}

	if _, error := h2_exchange_client(x); error != nil {
		return
	}

	if x._closed {
		return
	}

	h2_exchange_fail(x, .Host_Cancelled, {}, true)
}

// Releases the exchange: resets its stream when it is still open (NO_ERROR
// once the whole response arrived and only the upload is left, CANCEL
// otherwise), drops unread input, closes its tunnel and frees its head and
// trailers. A tunnel that ended both ways (h2_tunnel_finish called and the
// server's END_STREAM read, as after a websocket's clean close) is never
// reset: the END_STREAM it queued still goes out, and the connection does not
// close before it left.
// The engine reaps the stream later (surf's retired requests,
// src/http2.odin:1947-2004).
// x is zero after it and may begin again. Call it on the client's task or on
// no task (on_done); a call from another task panics (docs/errors.md, section
// 4).
h2_exchange_destroy :: proc(x: ^H2_Exchange) {
	if x == nil || x._self != x {
		return
	}

	c := x._client

	if c != nil && c._self == c {
		if !owner_or_idle(c._driver.task, "h2_exchange_destroy") {
			return
		}

		d := &c._driver

		if state := x._tunnel;
		   !x._closed &&
		       state != nil &&
		       state.fin_sent &&
		       state.input.end &&
		       !state.remote_reset &&
		       !state.reset_sent {
			// A tunnel that ended both ways: the END_STREAM it queued still
			// goes out and closes the stream. A reset now would cancel a
			// stream the server saw end cleanly.
			h2_exchange_close(x)
		}

		if !x._closed && x._error == nil && x._tunnel == nil && x._input.end {
			// The response ended but the upload did not: the exchange
			// succeeded and only its request body is left, so the stream
			// stops with NO_ERROR (as a server stops an upload it no longer
			// needs, RFC 9113 section 8.1), not CANCEL. A server's own
			// RST_STREAM(NO_ERROR) may still be on its way.
			if !x._reset_sent && d.engine_ready && !d.aborted {
				_ = http2.connection_reset(&d.engine, x._handle, .No_Error)
				x._reset_sent = true
			}

			h2_exchange_close(x)
		}

		if !x._closed {
			h2_exchange_fail(x, .Host_Cancelled, {}, true)
		}

		h2_input_discard(d, &x._input)
		if x._tunnel != nil {
			h2_tunnel_release(d, x._tunnel)
			x._tunnel = nil
		}

		for &slot in c._exchanges {
			if slot == x {
				slot = nil
			}
		}

		h2_driver_remember(d, x._handle)
		c._changed = true
	}

	allocator := x._allocator
	h2_headers_free(&x._response.headers, &x._header_storage, allocator)
	h2_headers_free(&x._trailers, &x._trailer_storage, allocator)
	body_decoder_destroy(&x._decoder)
	x^ = {}
}

// on_wire: some of the connection's output left after the request was opened,
// so the server may have seen it (a failed exchange is then not safely
// retried). response_started: a head, 1xx included, arrived.
h2_exchange_sent :: proc(x: ^H2_Exchange) -> (on_wire: bool, response_started: bool) {
	if x == nil || x._self != x {
		return false, false
	}

	if c := x._client;
	   c != nil && c._self == c && !owner_or_idle(c._driver.task, "h2_exchange_sent") {
		return false, false
	}

	return x._on_wire, x._started
}

// Why the exchange failed, its most specific cause (h2_failure_cause): a
// budget's refusal, the body decoder's error, the engine's, the HTTP-level
// reason, else the Error its calls return (.Peer_Reset for the server's
// RST_STREAM). nil while it has not failed; valid until h2_exchange_destroy.
// After a begin that refused a ws or wss URL, that refusal.
h2_exchange_failure :: proc(x: ^H2_Exchange) -> Error {
	return h2_failure_cause(h2_exchange_detail(x, "h2_exchange_failure"))
}

// The HTTP/2 error code of the server's RST_STREAM or GOAWAY that ended the
// exchange (an H2_Error_Code), zero when neither did.
h2_exchange_peer_code :: proc(x: ^H2_Exchange) -> u32 {
	return h2_exchange_detail(x, "h2_exchange_peer_code").peer_code
}

// True when the server did not process the request (a GOAWAY below its id, or
// REFUSED_STREAM): it may be retried on another connection.
h2_exchange_not_processed :: proc(x: ^H2_Exchange) -> bool {
	return h2_exchange_detail(x, "h2_exchange_not_processed").not_processed
}

h2_exchange_detail :: proc(x: ^H2_Exchange, name: string) -> H2_Failure_Detail {
	if x == nil {
		return {}
	}

	if x._self != x {
		// A begin that refused the request keeps why; a zero x has nothing.
		failure := x._failure
		failure.error = x._error
		return failure
	}

	if c := x._client; c != nil && c._self == c && !owner_or_idle(c._driver.task, name) {
		return {}
	}

	failure := x._failure
	failure.error = x._error

	return failure
}

// Opens an extended CONNECT stream (RFC 8441) for protocol, such as
// "websocket", to authority and path (which starts with '/', or is empty
// for "/"), with headers, and fills out. The scheme follows the Stream: https
// over TLS, http over TCP. x is the caller's zeroed exchange; its head arrives
// through h2_exchange_head(x). Until then the tunnel's reads and writes are
// .Pending. A 2xx head opens the tunnel, which then carries the DATA both ways
// (h2_exchange_read(x) is .Wrong_Phase); any other head closes it, and the
// response body is read from x.
//
// .Pending until the server's SETTINGS arrived; .Unsupported_Operation when they did not
// enable the extended CONNECT protocol. Other errors as h2_exchange_begin.
h2_tunnel_open :: proc(
	c: ^H2_Client,
	x: ^H2_Exchange,
	authority, path, protocol: string,
	headers: []http.Header,
	out: ^H2_Tunnel,
) -> Error {
	if x == nil || out == nil || protocol == "" {
		return General_Error.Invalid_Config
	}

	if !h2_client_valid(c) {
		return .Not_Initialized
	}

	if !is_current_task(c._driver.task) {
		return .Wrong_Task
	}

	if x._self == x {
		return General_Error.Already_Initialized
	}

	h2_client_enter(c)
	if !h2_client_open_allowed(c) {
		return h2_client_closed_error(c)
	}

	if !c._ready {
		// As h2_exchange_begin's .Pending: the resume that takes the
		// server's SETTINGS yields, so the caller retries.
		c._open_blocked = true
		return .Pending
	}

	d := &c._driver
	send, _, known := http2.connection_connect_protocol(&d.engine)

	if !known {
		// c._ready says the server's SETTINGS arrived.
		return internal_fault()
	}

	if !send {
		return .Unsupported_Operation
	}

	if path != "" && path[0] != '/' {
		return General_Error.Invalid_Config
	}

	// A free slot, or room for the slots to grow (h2_tunnel_create).
	room := len(d.tunnels) < d.tunnels_max

	for state in d.tunnels {
		if state == nil {
			room = true
			break
		}
	}

	if !room {
		// Every tunnel slot is taken; one frees when its tunnel ends, and the
		// resume that frees it yields, as for h2_exchange_begin.
		c._open_blocked = true
		return .Pending
	}

	scheme := "https://" if d.stream.kind == .TLS_Client else "http://"
	url := c._url

	if len(scheme) + len(authority) + len(path) > len(url) {
		return .Capacity
	}

	at := copy(url, scheme)
	at += copy(url[at:], authority)
	at += copy(url[at:], path)
	request := http.Request {
		url     = string(url[:at]),
		headers = headers,
	}

	count, mapped := h2_client_fields(d.fields, d.names, c._headers, request, -1, protocol, "")

	if mapped != nil {
		x._error = h2_fields_error(mapped)
		x._failure = { http = mapped }
		return x._error
	}

	if error := h2_client_open(c, x, d.fields[:count], false, "CONNECT", {}); error != nil {
		return error
	}

	state, created := h2_tunnel_create(d, x._handle, x)

	if !created {
		h2_exchange_fail(x, mem.Allocator_Error.Out_Of_Memory, { http = .Out_Of_Memory }, true)
		failure, error := x._failure, x._error
		h2_exchange_destroy(x)
		x._error, x._failure = error, failure

		return error
	}

	state.head_pending = true
	x._tunnel = state
	out^ = state.view

	return {}
}

// ---------------------------------------------------------------------------
// The client role on the shared driver.

h2_client_valid :: proc(c: ^H2_Client) -> bool {
	return c != nil && c._self == c
}

// The first h2_ call of a resume drives the Stream, so TLS callbacks that
// completed since the last resume are seen.
h2_client_enter :: proc(c: ^H2_Client) {
	if c._driven {
		return
	}

	c._driven = true
	d := &c._driver

	if error := stream_drive(d.stream); error != nil && !d.closing {
		h2_driver_lost(d, error)
	}
}

// The error of an exchange or tunnel that cannot open: h2_client_shutdown ran
// (.Handle_Closed), the server sent GOAWAY (.EOF), or the connection's own
// failure.
// owner_or_idle for a live exchange's client task.
h2_exchange_owner_or_idle :: proc(x: ^H2_Exchange, name: string) -> bool {
	if x == nil || x._self != x {
		return true
	}

	if c := x._client; c != nil && c._self == c {
		return owner_or_idle(c._driver.task, name)
	}

	return true
}

h2_client_closed_error :: proc(c: ^H2_Client) -> Error {
	d := &c._driver

	switch {
	case c._goaway:
		return .EOF
	case d.error != nil:
		return d.error
	}

	return .Handle_Closed
}

// h2_client_fields' refusal: a field section the client cannot send, one that
// does not fit included, is the caller's request.
h2_fields_error :: proc(mapped: http.Error) -> Error {
	return General_Error.Invalid_Config
}

// Resolves a configuration: defaults, validity and the limits.
h2_client_config_resolve :: proc(config: H2_Client_Config) -> (H2_Client_Config, H2_Limits, bool) {
	result := config
	limits := config.limits if config.limits != {} else H2_CLIENT_DEFAULT_LIMITS

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	if result.ingress_bytes == 0 {
		result.ingress_bytes = H2_DEFAULT_INGRESS
	}

	if result.settings_timeout == 0 {
		result.settings_timeout = H2_DEFAULT_SETTINGS_TIMEOUT
	}

	if result.max_response_body_bytes == 0 {
		result.max_response_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	}

	if result.max_decoded_bytes == 0 {
		result.max_decoded_bytes = result.max_response_body_bytes
	}

	if result.max_informational == 0 {
		result.max_informational = H2_DEFAULT_INFORMATIONAL
	}

	idle, idle_valid := client_body_idle_resolve(result.body_idle_timeout)
	result.body_idle_timeout = idle
	if !idle_valid { return result, limits, false }
	if result.ingress_bytes < http2.FRAME_HEADER_SIZE { return result, limits, false }
	if result.settings_timeout < 0 { return result, limits, false }
	if result.max_informational < 0 { return result, limits, false }
	if result.max_response_body_bytes < 0 { return result, limits, false }
	if result.max_response_body_bytes > http.MAX_BODY_SIZE { return result, limits, false }
	if result.max_decoded_bytes < 0 { return result, limits, false }
	if result.max_decoded_bytes > http.MAX_BODY_SIZE { return result, limits, false }

	if streams, managed, ok := h2_scope_streams(config.scope, config.connection_limits); !ok {
		return result, limits, false
	} else if managed && streams < u64(limits.streams) {
		limits.streams = int(streams)
	}

	if limits.streams < 1 { return result, limits, false }
	if http2.limits_validate(limits) != nil { return result, limits, false }
	if !h2_limits_send_pool_valid(limits) { return result, limits, false }

	result.limits = limits

	return result, limits, true
}

// The accept-encoding value for the codings a client decodes; "" for none.
h2_accept_encoding :: proc(decode: bit_set[Coding]) -> string {
	switch {
	case .Brotli in decode && .Gzip in decode:
		return "br, gzip"
	case .Brotli in decode:
		return "br"
	case .Gzip in decode:
		return "gzip"
	}

	return ""
}

// The accept-encoding a request without its own advertises over HTTP/2 and
// HTTP/3: accept, the codings the client decodes (h2_accept_encoding; "" adds
// no field), or identity alone for a Range request, as the HTTP/1.1 encoder
// writes it (RFC 9110 section 15.3.7: the range of a coded representation
// cannot be decoded alone, and an absent field would let the server code a
// 200 it answers in place of the range).
h2_request_accept :: proc(ranged: bool, accept: string) -> string {
	return "identity" if ranged else accept
}

// Builds a request's field section in fields (surf h2_fields and h2_field,
// src/http2.odin:1091-1177): http.request_fields into headers, then
// accept-encoding when accept is not "" and the request has none, copied to
// fields with the sensitive names never indexed.
h2_client_fields :: proc(
	fields: []hpack.Field,
	names: []u8,
	headers: []http.Header,
	request: http.Request,
	content_length: i64,
	protocol: string,
	accept: string,
) -> (
	int,
	http.Error,
) {
	limit := min(len(fields), len(headers))

	if limit < 1 {
		return 0, .Header_Limit
	}

	count, error := http.request_fields(
		request,
		names,
		headers[:limit - 1],
		content_length,
		protocol,
	)

	if error != nil {
		return 0, error
	}

	if accept != "" {
		present := false

		for header in headers[:count] {
			if header.name == "accept-encoding" {
				present = true
				break
			}
		}

		if !present {
			headers[count] = { "accept-encoding", accept }
			count += 1
		}
	}

	for header, i in headers[:count] {
		name := header.name
		fields[i] = {
			name          = name,
			value         = header.value,
			never_indexed =
				name == "authorization" ||
				name == "proxy-authorization" ||
				name == "cookie" ||
				name == "set-cookie",
		}
	}

	return count, {}
}

// New exchanges are allowed: no close, GOAWAY or failure.
h2_client_open_allowed :: proc(c: ^H2_Client) -> bool {
	d := &c._driver

	return !c._closing &&
		!c._goaway &&
		!d.closing &&
		!d.failed &&
		!d.peer_gone &&
		!d.write_failed &&
		!d.shutdown &&
		d.engine_ready
}

h2_client_open_count :: proc(c: ^H2_Client) -> int {
	count := 0

	for x in c._exchanges {
		if x != nil && !x._closed {
			count += 1
		}
	}

	return count
}

h2_client_can_open_now :: proc(c: ^H2_Client) -> bool {
	if !h2_client_open_allowed(c) {
		return false
	}

	open := h2_client_open_count(c)

	if open >= c._driver.limits.streams {
		return false
	}

	if peer, present := c._peer_streams.?; present && u64(open) >= u64(peer) {
		return false
	}

	for x in c._exchanges {
		if x == nil {
			return true
		}
	}

	return false
}

// Opens the stream and registers x (surf h2_submit and h2_open,
// src/http2.odin:1029-1089).
h2_client_open :: proc(
	c: ^H2_Client,
	x: ^H2_Exchange,
	fields: []hpack.Field,
	end_stream: bool,
	method: string,
	deadline: Deadline,
) -> Error {
	d := &c._driver
	slot := -1

	for registered, i in c._exchanges {
		if registered == nil {
			slot = i
			break
		}
	}

	busy := h2_client_open_count(c) > 0 || d.reap_count > 0 || !c._ready

	if slot < 0 {
		if busy {
			c._open_blocked = true
			return .Pending
		}

		return .Capacity
	}

	handle, opened := http2.connection_open(&d.engine, fields, end_stream)
	// The engine refuses a stream once its metadata slots are taken; it
	// starts with 8 of them.
	if opened == http2.HTTP2_Error.Limit_Exceeded && h2_driver_grow(d) {
		handle, opened = http2.connection_open(&d.engine, fields, end_stream)
	}

	if opened == http2.HTTP2_Error.Limit_Exceeded {
		if busy {
			c._open_blocked = true
			return .Pending
		}

		return .Capacity
	}

	if opened != nil {
		return h2_engine_error(opened)
	}

	x^ = {
		_self      = x,
		_client    = c,
		_allocator = c._config.allocator,
		_handle    = handle,
		_method    = method,
		_deadline  = deadline,
		_finished  = end_stream,
		_body_left = -1,
	}

	x._response.content_length = -1
	c._exchanges[slot] = x

	return {}
}

// The client of a live exchange, on its task; drives the Stream when this is
// the resume's first call.
h2_exchange_client :: proc(x: ^H2_Exchange) -> (^H2_Client, Error) {
	if x == nil || x._self != x {
		return nil, .Not_Initialized
	}

	c := x._client

	if c == nil || c._self != c {
		return nil, .Handle_Closed
	}

	if !is_current_task(c._driver.task) {
		return nil, .Wrong_Task
	}

	h2_client_enter(c)

	return c, {}
}

h2_client_find :: proc(c: ^H2_Client, handle: http2.Stream_Handle) -> ^H2_Exchange {
	if handle.stream_id == 0 {
		return nil
	}

	for x in c._exchanges {
		if x != nil && x._handle == handle {
			return x
		}
	}

	return nil
}

h2_client_has_streams :: proc(owner: rawptr) -> bool {
	return h2_client_open_count(cast(^H2_Client)owner) > 0
}

h2_client_tunnel_changed :: proc(owner: rawptr, state: ^H2_Tunnel_State) {
	c := cast(^H2_Client)owner
	c._changed = true
}

// Marks the exchange's stream ended and hands it to the reaper.
h2_exchange_close :: proc(x: ^H2_Exchange) {
	if x._closed {
		return
	}

	x._closed = true
	h2_driver_remember(&x._client._driver, x._handle)
}

// Fails the exchange once (surf h2_fail, src/http2.odin:738-755): error is
// what its calls return from now on. reset sends RST_STREAM(CANCEL) when the
// stream is still open. Unread input is dropped.
h2_exchange_fail :: proc(x: ^H2_Exchange, error: Error, failure: H2_Failure_Detail, reset: bool) {
	if x._error != nil {
		return
	}

	d := &x._client._driver

	if reset && !x._closed && !x._reset_sent && d.engine_ready && !d.aborted {
		_ = http2.connection_reset(&d.engine, x._handle, .Cancel)
		x._reset_sent = true
	}

	x._error = error
	merged := failure

	if merged.http == nil {
		merged.http = x._failure.http
	}

	x._failure = merged
	h2_input_discard(d, &x._input)
	if state := x._tunnel; state != nil && !state.closed {
		state.closed = true
		if reset {
			state.reset_sent = true
		}

		h2_input_discard(d, &state.input)
		state.dirty = true
	}

	h2_exchange_close(x)
}

// The readiness the caller acts on; a change makes the resume yield.
h2_exchange_readiness :: proc(c: ^H2_Client, x: ^H2_Exchange) -> H2_Exchange_Readiness {
	r := H2_Exchange_Readiness {
		bytes         = h2_input_bytes(&c._driver, &x._input),
		informational = x._informational,
		error         = x._error,
		end           = x._input.end,
		head          = x._head,
		trailers      = x._trailers != nil,
		closed        = x._closed,
	}

	d := &c._driver

	if x._tunnel == nil && !x._finished && !x._closed && x._error == nil && d.engine_ready {
		output, ok := http2.connection_stream_output(&d.engine, x._handle)
		r.writable = ok && h2_output_writable(output)
	}

	return r
}

// The client's engine events (surf h2_apply, src/http2.odin:1407-1552). A
// tunnel's DATA, END_STREAM and reset never reach it (the driver's).
h2_client_event :: proc(owner: rawptr, view: http2.Event_View) -> H2_Event_Outcome {
	c := cast(^H2_Client)owner
	d := &c._driver

	#partial switch value in view.payload {
	case http2.Ready_Event:
		c._ready = true
	case http2.Peer_Settings_Event:
		c._peer_streams = value.settings.max_concurrent_streams
	case http2.Headers_Event:
		x := h2_client_find(c, value.stream)

		if x == nil || x._error != nil {
			break
		}

		#partial switch value.kind {
		case .Response:
			h2_client_head(c, x, value)
		case .Trailers:
			if x._trailers == nil {
				headers, storage, ok := h2_fields_clone(value.summary.fields, x._allocator)

				if !ok {
					h2_exchange_fail(
						x,
						mem.Allocator_Error.Out_Of_Memory,
						{ http = .Out_Of_Memory },
						true,
					)
					break
				}

				x._trailers, x._trailer_storage = headers, storage
			}

			x._input.end = true
		}
	case http2.Data_Event:
		x := h2_client_find(c, value.stream)

		if x == nil || x._error != nil {
			return .Release
		}

		if value.octets > 0 && !http.response_body_allowed(x._response.status, x._method) {
			h2_exchange_fail(x, protocol_failed(), { http = .Conflicting_Framing }, true)
			return .Release
		}

		if x._received + u64(value.octets) > u64(c._config.max_response_body_bytes) {
			h2_exchange_fail(x, .Capacity, { http = .Body_Oversized }, true)
			return .Release
		}

		h2_input_push(&x._input, value)
		x._received += u64(value.octets)
		if value.octets > 0 {
			idle_clock_stop(&x._idle)
		}

		return .Taken
	case http2.Stream_End_Event:
		if x := h2_client_find(c, value.stream); x != nil && x._error == nil {
			x._input.end = true
		}
	case http2.Reset_Event:
		x := h2_client_find(c, value.stream)

		if x == nil {
			h2_driver_remember(d, value.stream)
			break
		}

		if x._reset_sent || x._error != nil {
			break
		}

		if x._input.end && (value.code == .No_Error || x._head) {
			// RFC 9113 section 8.1: with NO_ERROR the response is complete
			// and the server wants no more of the request body. Any other
			// code after END_STREAM (a CANCEL from a server that stops the
			// upload once it answered) cannot take back a response that
			// arrived whole: its buffered octets are read to their end, as
			// Go's transport keeps them (endStream closes the pipe with
			// io.EOF before processResetStream can replace it), and the
			// code stays readable through h2_exchange_peer_code.
			if value.code != .No_Error {
				x._failure.peer_code = u32(value.code)
			}

			x._finished = true
			h2_exchange_close(x)
			break
		}

		if x._head && x._method == "HEAD" && x._tunnel == nil {
			// A HEAD response has no content (RFC 9113 section 8.1.1): the
			// final head is the whole response. DATA after it was discarded
			// and reset the stream (PROTOCOL_ERROR); like any later reset it
			// ends the exchange as complete, as Go's transport does.
			x._input.end, x._finished = true, true
			h2_exchange_close(x)
			break
		}

		if !value.remote {
			// The engine reset the stream itself (its RST_STREAM is already
			// queued): a response head over header_list_bytes or header_fields
			// that it decoded and dropped (ENHANCE_YOUR_CALM, RFC 9113
			// section 10.5.1) is this side's bound, as HTTP/1.1's
			// Header_Oversized; any other code is the server's malformed
			// message or broken stream rule (PROTOCOL_ERROR, ...), invalid
			// peer data like HTTP/1.1's. Neither is the server's reset, so
			// peer_code stays zero.
			if value.code == .Enhance_Your_Calm {
				h2_exchange_fail(x, .Capacity, { http = .Header_Oversized }, false)
			} else {
				h2_exchange_fail(
					x,
					protocol_failed(),
					{ http = .Invalid_Header, engine = value.code },
					false,
				)
			}

			break
		}

		// REFUSED_STREAM: the server did not process the request (RFC 9113
		// section 8.7). The engine's Not_Processed_Event for it comes after
		// this reset, which already failed the exchange.
		failure := H2_Failure_Detail {
			http          = .IO_Failed,
			peer_code     = u32(value.code),
			not_processed = !x._started && value.code == .Refused_Stream,
		}

		h2_exchange_fail(x, .Peer_Reset, failure, false)
	case http2.Not_Processed_Event:
		if x := h2_client_find(c, value.stream); x != nil && x._error == nil {
			failure := H2_Failure_Detail {
				http          = .IO_Failed,
				peer_code     = u32(value.code),
				not_processed = !x._started,
			}

			// REFUSED_STREAM resets the stream; a GOAWAY below its id closes
			// the connection to it. Either way it may be retried elsewhere.
			error := .Peer_Reset if value.reason == .Peer_Refused else General_Error.EOF
			h2_exchange_fail(x, error, failure, false)
		}

		h2_driver_remember(d, value.stream)
	case http2.Goaway_Event:
		if !c._goaway || value.last_stream_id < c._goaway_last {
			c._goaway_last = value.last_stream_id
		}

		c._goaway = true
		c._failure.peer_code = u32(value.code)
		c._failure.peer_debug = c._goaway_debug[:copy(c._goaway_debug[:], value.debug)]
		if !d.peer_gone && value.code != .No_Error {
			d.peer_gone, d.peer_goaway = true, true
		}

		h2_driver_shutdown(d)
	case http2.Terminal_Event:
		d.failed = true
		c._failure.engine = value.error
		c._sent_code = u32(value.code)
		h2_driver_record(d, h2_terminal_error(value.error))
	}

	return .Release
}

// A response head (surf 1433-1484 and h2_copy_headers 1563-1651).
h2_client_head :: proc(c: ^H2_Client, x: ^H2_Exchange, value: http2.Headers_Event) {
	status := int(value.summary.status)
	x._started = true
	if status < 200 {
		x._informational += 1
		if x._informational > c._config.max_informational {
			h2_exchange_fail(x, .Capacity, { http = .Too_Many_Informational }, true)
		}

		return
	}

	if x._head {
		h2_exchange_fail(x, protocol_failed(), { http = .Invalid_Status }, true)
		return
	}

	headers, storage, ok := h2_fields_clone(value.summary.fields, x._allocator)

	if !ok {
		h2_exchange_fail(x, mem.Allocator_Error.Out_Of_Memory, { http = .Out_Of_Memory }, true)
		return
	}

	x._response = {
		status         = status,
		headers        = headers,
		content_length = -1,
	}

	x._header_storage = storage
	x._head = true
	if x._deadline_head {
		x._deadline = {}
	}

	if length, present := value.summary.content_length.?; present {
		// A response to HEAD, a 204 or a 304 carries no content: its
		// Content-Length names the selected representation, not octets
		// that travel (RFC 9110 sections 8.6 and 9.3.2), so it is not a
		// body over the limit. The DATA path bounds the octets received,
		// as the HTTP/1.1 client does (response_apply_method clears the
		// framing before its check) and the HTTP/3 client, which only
		// records the value.
		if length > u64(c._config.max_response_body_bytes) &&
		   http.response_body_allowed(status, x._method) {
			h2_exchange_fail(x, .Capacity, { http = .Body_Oversized }, true)
			return
		}

		x._response.content_length = i64(length)
	}

	if value.end_stream {
		x._input.end = true
	}

	if state := x._tunnel; state != nil {
		h2_tunnel_head_received(state, status)
		if !state.refused {
			return
		}
	}

	// A 206 carries a range of the coded representation, which cannot be
	// decoded on its own (RFC 9110 section 15.3.7): it passes through.
	if c._config.decode != {} &&
	   !x._decode_off &&
	   status != 206 &&
	   http.response_body_allowed(status, x._method) &&
	   h2_one_content_encoding(headers) {
		for header in headers {
			if header.name != "content-encoding" {
				continue
			}

			coding, known := http.content_encoding_parse(header.value)

			if !known || coding == .Identity || coding not_in c._config.decode {
				break
			}

			config := Body_Decoder_Config {
				coding            = coding,
				max_encoded_bytes = c._config.max_response_body_bytes,
				max_decoded_bytes = c._config.max_decoded_bytes,
				// A response may declare any window RFC 7932 defines. Its memory
				// is the client's, bounded by its own request limits, and never
				// counts against a server's, even when a handler drives it.
				brotli_window     = BODY_DECODER_MAX_BROTLI_WINDOW,
				uncounted         = true,
				allocator         = x._allocator,
			}

			if error := body_decoder_init(&x._decoder, config); error != nil {
				detail: http.Error = .Content_Decoding_Failed
				if allocation, failed := error.(mem.Allocator_Error); failed {
					detail = allocation
				}

				h2_exchange_fail(x, error, { http = detail }, true)
				return
			}

			x._decoding = true
			x._response.coding = coding
			x._response.content_length = -1
			break
		}
	}
}

// Exactly one content-encoding field: codings stacked over two fields pass
// through undecoded, as over HTTP/1.1, since decoding only the outermost
// would leave a body the caller cannot tell apart (RFC 9110 section 8.4).
h2_one_content_encoding :: proc(headers: []http.Header) -> bool {
	count := 0

	for header in headers {
		if http.ascii_equal_fold(header.name, "content-encoding") {
			count += 1
		}
	}

	return count == 1
}

// A copy of a field section's regular fields in one block from allocator.
h2_fields_clone :: proc(
	fields: []hpack.Field,
	allocator: mem.Allocator,
) -> ([]http.Header, []u8, bool) {
	count, bytes := 0, 0

	for field in fields {
		if len(field.name) > 0 && field.name[0] != ':' {
			count += 1
			bytes += len(field.name) + len(field.value)
		}
	}

	if count == 0 {
		return nil, nil, true
	}

	storage, failed := make([]u8, max(bytes, 1), allocator)

	if failed != nil {
		return nil, nil, false
	}

	headers, failure := make([]http.Header, count, allocator)

	if failure != nil {
		delete(storage, allocator)
		return nil, nil, false
	}

	at, index := 0, 0

	for field in fields {
		if len(field.name) == 0 || field.name[0] == ':' {
			continue
		}

		name_at := at
		at += copy(storage[at:], field.name)
		value_at := at
		at += copy(storage[at:], field.value)
		headers[index] = { string(storage[name_at:value_at]), string(storage[value_at:at]) }
		index += 1
	}

	return headers, storage, true
}

// Ends the request: trailers, or an empty DATA with END_STREAM (surf
// h2_send_body, src/http2.odin:1207-1303).
h2_exchange_end :: proc(c: ^H2_Client, x: ^H2_Exchange, trailers: []http.Header) -> Error {
	d := &c._driver
	output, ok := http2.connection_stream_output(&d.engine, x._handle)

	if !ok {
		return .Handle_Closed
	}

	if !h2_output_room(output) {
		return .Pending
	}

	if len(trailers) > 0 {
		fields, built := h2_response_fields(d.fields, d.names, 0, trailers, -1, false)

		if !built {
			// More trailers than the field scratch holds.
			return .Capacity
		}

		sent := http2.connection_send_trailers(&d.engine, x._handle, fields)

		if sent == http2.HTTP2_Error.Limit_Exceeded {
			return .Pending
		}

		if sent != nil {
			return h2_engine_error(sent)
		}

	} else {
		empty: owned.Chunk
		empty, _ = owned.copy_bounded(nil, 0, d.allocator)
		sent := http2.connection_send_data(&d.engine, x._handle, &empty, true)

		if sent != nil {
			owned.destroy(&empty)
			if sent == http2.HTTP2_Error.Limit_Exceeded {
				return .Pending
			}

			return h2_engine_error(sent)
		}
	}

	x._finished = true

	return {}
}

// Reads and decodes buffered input into buffer, returning credit for the
// encoded bytes taken.
h2_exchange_decode :: proc(x: ^H2_Exchange, d: ^H2_Driver, buffer: []u8) -> (int, Error) {
	input := &x._input
	read := 0
	decode_failed :: proc(x: ^H2_Exchange, failure: Coding_Decode_Error) -> (int, Error) {
		h2_exchange_fail(
			x,
			decode_failure(failure),
			{ http = .Content_Decoding_Failed, decode = failure },
			!x._input.end,
		)
		return 0, x._error
	}

	for read < len(buffer) && !x._decode_done {
		unread := h2_input_bytes(d, input)

		if unread == 0 {
			if !input.end {
				break
			}

			if !x._coded_seen {
				// Content-Encoding on an empty body: empty, as Go reads it.
				x._decode_done = true
				break
			}

			r := body_decoder_step(&x._decoder, nil, buffer[read:], true)

			if r.err != .None {
				return decode_failed(x, r.err)
			}

			read += r.produced
			if r.status == .Done {
				x._decode_done = true
			} else if r.produced == 0 {
				break
			}

			continue
		}

		x._coded_seen = true
		view, _ := http2.connection_read_view(&d.engine, input.handle)
		last := input.end && len(view) == unread
		r := body_decoder_step(&x._decoder, view, buffer[read:], last)

		if r.err != .None {
			return decode_failed(x, r.err)
		}

		if r.consumed > 0 {
			_ = http2.connection_read_advance(&d.engine, input.handle, r.consumed)
		}

		read += r.produced
		if r.consumed == 0 && r.produced == 0 {
			break
		}

		if r.status == .Done {
			x._decode_done = true
		}
	}

	if x._decode_done && h2_input_bytes(d, input) > 0 {
		// Bytes after the end of the coded body.
		return decode_failed(x, .Trailing_Data)
	}

	if read > 0 {
		return read, {}
	}

	if x._decode_done && input.end && h2_input_bytes(d, input) == 0 {
		return 0, .EOF
	}

	if len(buffer) == 0 {
		return 0, {}
	}

	if x._closed && !input.end {
		return 0, .Handle_Closed
	}

	return 0, .Pending
}

// Per-exchange upkeep after the events: deadlines, finished tunnels, ended
// streams, and the drain of h2_client_shutdown.
h2_client_exchanges :: proc(c: ^H2_Client) -> bool {
	d := &c._driver
	progress := false

	if (c._closing || c._goaway) && !d.shutdown {
		// The engine refuses the GOAWAY while the server's SETTINGS are
		// still being applied or its control pool is full
		// (Limit_Exceeded), and h2_driver_finished waits for d.shutdown:
		// asked once, a refused shutdown would leave the connection open
		// with no deadline until the server closes it. It is asked again
		// on every pass until it took, as the server's h2_driver_deadlines
		// does. Only the first pass and the one that succeeds are progress:
		// the passes in between are driven by the engine's own work.
		h2_driver_shutdown(d)
		if d.shutdown || !c._close_seen {
			progress = true
		}

		c._close_seen = true
	}

	drained := c._closing && c._drain != {} && deadline_expired(d.runtime, c._drain)

	if drained {
		c._drain = {}
	}

	for x in c._exchanges {
		if x == nil || x._closed {
			continue
		}

		if drained ||
		   (x._deadline != {} && deadline_expired(d.runtime, x._deadline)) ||
		   !h2_exchange_idle_check(c, x) {
			h2_exchange_fail(x, .Deadline_Exceeded, { http = .Deadline_Failed }, true)
			progress = true
			continue
		}

		if state := x._tunnel; state != nil && !state.refused {
			if state.closed {
				h2_exchange_close(x)
				progress = true
			}

			continue
		}

		if x._input.end && !x._finished && x._tunnel != nil {
			// A refused tunnel: its response ended, so end the request too.
			if h2_exchange_end(c, x, nil) == nil {
				progress = true
			}
		}

		if x._finished && x._input.end {
			h2_exchange_close(x)
			progress = true
		}
	}

	return progress
}

// Fails every exchange whose response did not end: the connection closed.
h2_client_close_all :: proc(c: ^H2_Client) {
	d := &c._driver

	for x in c._exchanges {
		if x == nil || x._closed {
			continue
		}

		if x._input.end && x._head && x._tunnel == nil {
			h2_exchange_close(x)
			continue
		}

		// The connection's own Error when it failed (the Stream's with its
		// cause, the engine's, a timeout), .EOF after the server's
		// GOAWAY, .Handle_Closed when it closed here.
		error := d.error

		if error == nil {
			error = .EOF if c._goaway else .Handle_Closed
		}

		failure := H2_Failure_Detail {
			http      = .IO_Failed,
			engine    = c._failure.engine,
			peer_code = c._failure.peer_code,
			// A stream above the GOAWAY's last stream identifier was not
			// processed (RFC 9113 section 8.7), whether or not the engine's
			// Not_Processed_Event for it was delivered before the
			// connection closed: the peer's close can arrive in the same
			// read as its GOAWAY.
			not_processed = !x._started && c._goaway && x._handle.stream_id > c._goaway_last,
		}

		h2_exchange_fail(x, error, failure, false)
	}
}

// One pass of the resume loop: the driver's steps around the client's.
h2_client_pass :: proc(c: ^H2_Client) -> bool {
	d := &c._driver
	progress := false

	if d.closing {
		return false
	}

	if h2_driver_read(d) {
		progress = true
	}

	if h2_driver_feed(d) {
		progress = true
	}

	// Input before timers, as nginx orders them: what the peer sent while the
	// task was not running (a SETTINGS ACK, the rest of a frame, a request)
	// is read before the connection's deadlines are judged.
	if h2_driver_deadlines(d) {
		progress = true
	}

	if h2_driver_pump(d) {
		progress = true
	}

	if h2_client_exchanges(c) {
		progress = true
	}

	if h2_driver_tunnels(d) {
		progress = true
	}

	if h2_driver_reap(d) {
		progress = true
	}

	if h2_driver_engine(d) {
		progress = true
	}

	if h2_driver_pump(d) {
		progress = true
	}

	if h2_driver_write(d) {
		progress = true
		for x in c._exchanges {
			if x != nil {
				x._on_wire = true
			}
		}
	}

	// After the write: see h2_driver_write_stall.
	if h2_driver_write_stall(d) {
		progress = true
	}

	if h2_driver_finished(d) {
		d.closing = true
		h2_client_close_all(c)
		progress = true
	}

	return progress
}

// The closing connection: close the Stream, then wait for its quiescence and
// for every exchange to be destroyed. finished reports that result is final.
h2_client_close_step :: proc(c: ^H2_Client) -> (result: Resume_Result, finished: bool) {
	d := &c._driver
	// The code of its own GOAWAY, when the engine ended the connection: the
	// Terminal_Event that carries it may still wait unpolled once the feed
	// failed the connection (h2_client_sent_code).
	if code, ended := http2.connection_terminal_code(&d.engine); ended && c._sent_code == 0 {
		c._sent_code = u32(code)
	}

	if !d.stream_closed {
		if h2_driver_abortive(d) {
			stream_abort(d.stream)
			d.stream_closed = true
		} else {
			deadline := d.close_deadline

			if deadline == {} {
				deadline = deadline_after(d.runtime, d.close_timeout)
				d.close_deadline = deadline
			}

			if stream_close(d.stream, deadline) != .Pending {
				d.stream_closed = true
			}
		}
	}

	if d.stream_closed && (d.stream_settled || stream_quiescent(d.stream)) {
		for x in c._exchanges {
			if x != nil {
				return .Waiting, false
			}
		}

		return .Done, true
	}

	return .Waiting, false
}

// The earliest exchange deadline and the drain deadline.
h2_client_next_deadline :: proc(c: ^H2_Client) -> Deadline {
	wake := c._drain if c._closing else {}

	for x in c._exchanges {
		if x != nil && !x._closed {
			wake = h2_earlier(wake, x._deadline)
			if !x._input.end {
				wake = h2_earlier(wake, idle_clock_deadline(&x._idle, c._driver.runtime))
			}
		}
	}

	return wake
}
