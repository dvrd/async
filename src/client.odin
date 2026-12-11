package async

// One HTTP client for one origin over HTTP/1.1, HTTP/2 and HTTP/3: it keeps
// the origin's connections on one task, picks the protocol for each request
// and falls back from HTTP/3 to TCP when nothing was sent.
//
// HTTP/3 is attempted with half the remaining deadline when the request may
// fall back to TCP, the whole of it otherwise, and the ALPN result after the
// TLS handshake picks the protocol, as surf does. Cross-origin pooling,
// redirects, retries other than the one below, cookies and the blocking
// buffered path stay surf's.
//
// Lifetime:
//
// - The task that owns the client calls client_begin, then on every resume
//   makes its client_ calls first and returns client_resume(c). The first
//   client_ call of a resume drives the client's Streams. Its on_cancel
//   returns client_cancel(c); its on_done calls client_destroy(c). Every
//   client_ call runs on that task. Never copy or move a Client or a
//   Client_Exchange between its begin and its destroy.
// - TCP: a request takes a free HTTP/2 stream, else an idle HTTP/1.1
//   connection, else waits for a new connection (ALPN "h2" makes it HTTP/2,
//   anything else HTTP/1.1), at most max_connections of them. Until the first
//   connection says which protocol the origin speaks only one is dialed.
// - HTTP/3 (.HTTP3 in protocols, an https URL): the request goes to h3_pool
//   first. When HTTP/3 fails without a response, the request is sent once
//   more over TCP when it was not cancelled, its deadline has not passed, and
//   either it is a GET or HEAD without a body or trailers none of which
//   reached the wire, or the server cannot have processed it (it rejected it,
//   or none of it reached the wire) and its body can be sent again
//   (client_tcp_allowed). While that may still happen it has half the
//   remaining deadline for HTTP/3, the rest kept for TCP, then the whole of
//   it (client_h3_attempt_deadline, client_h3_extend).
// - Retry (client_retry): a request whose caller pushed no body octet yet is
//   sent once more on another connection when the server cannot have
//   processed it: an idempotent request on a reused HTTP/1.1 connection that
//   failed before any response octet (the server closed the idle connection
//   as the request went out, RFC 9112 section 9.3.1), and any request HTTP/2
//   refused or left past its GOAWAY (not processed, RFC 9113 section 8.7).
//   HTTP/3 does the same for a request reset with H3_REQUEST_REJECTED or
//   above a GOAWAY's id (client_h3_retry, RFC 9114 sections 4.1.1 and 5.2),
//   and for one whose reused lane was lost before the server acknowledged
//   any of it (H3_Failure_Detail.lane_lost) when it never left the client or
//   its method is idempotent: it goes to h3_pool again, or to TCP when
//   HTTP/3 cannot begin.

import "core:mem"
import "core:strings"
import "core:time"
import http "http"
import http_api "http"
import tls_api "tls"

// HTTP/1.1 connections a client keeps when Client_Config.max_connections is
// zero.
CLIENT_DEFAULT_CONNECTIONS :: 6
// Requests that may wait for a TCP connection at once when
// Client_Config.max_queued is zero, as Envoy's max_pending_requests.
CLIENT_DEFAULT_MAX_QUEUED :: 1024
// Bounds a dial (DNS, connect, TLS) when Client_Config.dial_timeout is zero.
CLIENT_DEFAULT_DIAL_TIMEOUT :: 10 * time.Second
// Bounds an exchange begun without a deadline (client_exchange_begin) from
// that call, or from its fallback to TCP after HTTP/3 failed, until its final
// response head arrived, over HTTP/1.1 and HTTP/2, when
// Client_Config.head_timeout is zero: the dial, the request and the wait for
// the head. The body then has no bound but the caller's own and the silence
// body_idle_timeout allows.
CLIENT_DEFAULT_TIMEOUT :: 30 * time.Second
// client_exchange_begin's deadline for an exchange with no bound at all, not
// even CLIENT_DEFAULT_TIMEOUT before its head (HTTP/1.1 and HTTP/2; an HTTP/3
// attempt keeps its own 30 s). Its epoch is zero, which no Deadline the
// runtime makes has, so it never equals a real deadline.
CLIENT_NO_DEADLINE :: Deadline{at = max(i64), epoch = 0}
// Bounds the silence of a response body when body_idle_timeout is zero
// (Client_Config, H1_Exchange_Config, H2_Client_Config, H3_Pool_Config): how
// long a caller that reads the body may wait without one octet of it
// arriving, as Envoy's per_try_idle_timeout.
CLIENT_DEFAULT_BODY_IDLE_TIMEOUT :: 30 * time.Second
// The body_idle_timeout that turns the response body's idle bound off.
CLIENT_BODY_IDLE_OFF :: time.Duration(-1)

// The HTTP/3 attempt's bound for a request without a deadline: the pool
// needs one. It bounds the request until its head arrives, as head_timeout
// does over HTTP/1.1 and HTTP/2; body_idle_timeout guards the body.
CLIENT_H3_TIMEOUT :: CLIENT_DEFAULT_TIMEOUT
// Bounds a connection's graceful TLS close.
CLIENT_CLOSE_TIMEOUT :: 5 * time.Second
// The pause before the client dials again after a dial failed while other
// connections were still expected to take the waiting requests; it doubles
// with each failure in a row, up to CLIENT_DIAL_RETRY_MAX.
CLIENT_DIAL_RETRY :: 100 * time.Millisecond
CLIENT_DIAL_RETRY_MAX :: 2 * time.Second

// Settings of a Client. Zero values select the defaults named.
Client_Config :: struct {
	// Where the origin is: host, port, DNS, the address policy and TLS. Nil
	// tls dials cleartext. What the client sets itself must be left zero
	// (.Invalid_Config otherwise): deadline (dial_timeout bounds each dial)
	// and tls.next_protos (set from protocols). dns_ids is ignored: every dial draws
	// fresh query IDs, so a long-lived client never repeats them, and a value
	// given here has nothing to override. A zero stream.allocator is
	// allocator.
	dial:            Dial_Config,
	// Bounds each dial. Zero is CLIENT_DEFAULT_DIAL_TIMEOUT.
	dial_timeout:    time.Duration,
	// Bounds an exchange begun without a deadline, over HTTP/1.1 and HTTP/2,
	// from client_exchange_begin (or from its fallback after HTTP/3 failed)
	// until its final response head arrived (see CLIENT_DEFAULT_TIMEOUT). Zero is
	// CLIENT_DEFAULT_TIMEOUT; an HTTP/3 attempt keeps its own 30 s.
	head_timeout:    time.Duration,
	// Bounds the silence of a response body over HTTP/1.1, HTTP/2 and HTTP/3,
	// whatever the exchange's deadline: once the head arrived, a read that
	// finds nothing starts the timer and every body octet that arrives stops
	// it. Only time the caller waits on the server counts: a caller that does
	// not read holds the server back by flow control, and that wait is never
	// the server's fault (over HTTP/2 the timer also stops while the server
	// has no window left on the stream or the connection). On expiry the
	// exchange fails with .Deadline_Exceeded; its HTTP/2 or HTTP/3 stream is
	// reset and its HTTP/1.1 connection closed. It replaces the
	// body_idle_timeout of http1 and http2, which must be left zero
	// (.Invalid_Config otherwise), and of h3_pool for this client's
	// exchanges. Zero is CLIENT_DEFAULT_BODY_IDLE_TIMEOUT; CLIENT_BODY_IDLE_OFF
	// turns it off; any other negative value is .Invalid_Config.
	body_idle_timeout: time.Duration,
	// What the client speaks. Empty is { .HTTP1, .HTTP2 }. Cleartext HTTP/2 is
	// spoken with prior knowledge only when protocols holds exactly { .HTTP2 }
	// besides .HTTP3. .HTTP3 needs h3_pool and dial.tls: HTTP/3 carries only
	// https URLs, and a client without dial.tls takes only http URLs.
	protocols:       bit_set[Protocol],
	// HTTP/1.1 connections kept at once. Zero is CLIENT_DEFAULT_CONNECTIONS.
	max_connections: int,
	// Requests that may wait for a TCP connection at once (no free HTTP/2
	// stream, no idle HTTP/1.1 connection). One more is refused by
	// client_exchange_begin with .Capacity. Zero is CLIENT_DEFAULT_MAX_QUEUED;
	// negative is .Invalid_Config. HTTP/3 requests do not wait: one that
	// finds every lane of h3_pool held is refused by client_exchange_begin
	// with .Capacity in the same way.
	max_queued:      int,
	// How long a TCP connection takes new requests from its dial's end, as
	// Envoy's max_connection_duration: past it no request is given to it, an
	// idle HTTP/1.1 connection closes and a busy one closes once its exchange
	// ends, an HTTP/2 connection sends GOAWAY and closes once its streams
	// ended, and the requests after go to a new connection. HTTP/3 lanes
	// belong to h3_pool and are not counted. Zero is off; negative is
	// .Invalid_Config.
	max_connection_duration: time.Duration,
	// Each HTTP/1.1 exchange's settings. deadline is the request's
	// (client_exchange_begin) and must be left zero (.Invalid_Config
	// otherwise).
	http1:           H1_Exchange_Config,
	// The HTTP/2 connection's settings. A zero allocator is allocator.
	http2:           H2_Client_Config,
	// The pool HTTP/3 exchanges run on. Required with .HTTP3; borrowed, and may
	// be shared with other clients and tasks.
	h3_pool:         ^H3_Pool,
	// Allocates the client's connections. Zero is context.allocator at
	// client_begin.
	allocator:       mem.Allocator,
}

// One origin's connections. Never copy or move it after client_begin.
Client :: struct {
	_self:       ^Client,
	_runtime:    ^Runtime,
	_task:       ^Task,
	_config:     Client_Config,
	_alpn:       [2]string,
	_alpn_count: int,
	_secure:     bool,
	_conns:      [dynamic]^Client_Connection,
	_exchanges:  [dynamic]^Client_Exchange,
	// The last dial's TLS failure, for the queued exchanges that fail after it
	// while another connection was still expected to take them; cleared by
	// the next dial that succeeds.
	_dial_tls:   TLS_Error,
	// Dials that failed in a row, and when the next dial may start after
	// one failed while other connections stayed (client_dial_failed).
	_dial_failures: int,
	_dial_retry:    Deadline,
	// The first TCP connection said which protocol the origin speaks.
	_known:      bool,
	// The client's Streams were driven in this resume.
	_driven:     bool,
	// Something an exchange's owner has not seen yet changed.
	_changed:    bool,
	_closing:    bool,
	_drain:      Deadline,
	_drained:    bool,
	_cancelled:  bool,
}

// A response head. headers live until client_exchange_destroy.
Client_Response :: struct {
	protocol:       Protocol,
	status:         int,
	headers:        []HTTP_Header,
	// The body's length: -1 when unknown (or when it is decoded), 0 for none.
	content_length: i64,
	// The coding client_exchange_read decodes, .Identity when none. The
	// Content-Encoding field stays in headers after decoding, so a coded body
	// is told by coding, not by the field. A request that carries its own
	// Accept-Encoding is never decoded, on any protocol (as in Go), nor are
	// codings stacked in one field or over several (RFC 9110 section 8.4).
	coding:         Coding,
}

// Why an exchange failed, as it keeps it: the protocol it last ran on and that
// protocol's details. h3 is also set when HTTP/3 failed and the request fell
// back to TCP. tls is the TLS failure behind it (a certificate the roots do
// not trust, an alert): the connection's Stream's for HTTP/1.1 and HTTP/2,
// including a dial that failed in its handshake. HTTP/3 reports only that its
// certificate check failed (h3's client is .Certificate), which tls gives as
// Protocol_Error.Bad_Certificate.
Client_Failure_Detail :: struct {
	// The terminal Error, the one the exchange's calls return.
	error:    Error,
	protocol: Protocol,
	http:     http.Error,
	decode:   Coding_Decode_Error,
	h2:       H2_Failure_Detail,
	h3:       H3_Failure_Detail,
	tls:      TLS_Error,
	// The budget's refusal when error is a .Capacity it caused.
	budget:   Budget_Scope_Error,
}

// The most specific cause of an exchange's failure: the budget's refusal, the
// body decoder's error, the HTTP-level reason, the HTTP/2 engine's error, the
// TLS failure behind the connection, what HTTP/3's capsule said, else the
// Error the exchange's calls return.
client_failure_cause :: proc(f: Client_Failure_Detail) -> Error {
	if f.error == nil {
		return nil
	}

	if f.budget != .None {
		return f.budget
	}

	if f.decode != .None {
		return f.decode
	}

	if f.http != nil && f.http != .IO_Failed && f.http != .Deadline_Failed {
		return http_cause(f.http)
	}

	if f.protocol == .HTTP2 && f.h2.engine != nil {
		return http2_cause(f.h2.engine)
	}

	if f.tls != nil {
		return tls_cause(f.tls)
	}

	if f.protocol == .HTTP3 {
		f3 := f.h3
		f3.error = f.error
		return h3_failure_cause(f3)
	}

	return f.error
}

// One request and its response on a Client. Zero it before
// client_exchange_begin and never move it until client_exchange_destroy.
Client_Exchange :: struct {
	_self:           ^Client_Exchange,
	_client:         ^Client,
	_state:          Client_Exchange_State,
	_request:        ^HTTP_Request,
	// The request without the connection-specific fields
	// client_request_map took out (then _request points at _mapped), the
	// field array it owns, and whether the caller asked to close.
	_mapped:         HTTP_Request,
	_mapped_headers: []HTTP_Header,
	_mapped_from:    mem.Allocator,
	_close:          bool,
	_content_length: i64,
	// The caller's deadline (zero for none or CLIENT_NO_DEADLINE), and the
	// one the request keeps over TCP: the caller's, else head_timeout from
	// client_exchange_begin, or from the fallback after HTTP/3 failed, until
	// the head arrived (_head_bound), else none.
	_deadline:       Deadline,
	_tcp_deadline:   Deadline,
	_head_bound:     bool,
	// The HTTP/3 attempt keeps half of _deadline for a fallback to TCP
	// (client_h3_attempt_deadline) until it can no longer fall back
	// (client_h3_extend).
	_h3_halved:      bool,
	_conn:           ^Client_Connection,
	_h1:             H1_Exchange,
	_h2:             H2_Exchange,
	_h3:             H3_Exchange,
	// Request body bytes the caller pushed, and whether it finished the
	// request (with trailers).
	_written:        i64,
	_finished:       bool,
	_trailers:       bool,
	// The request fell back from HTTP/3, or is retried: finish it again on its
	// new exchange.
	_replay:         bool,
	_fell_back:      bool,
	// It runs on an HTTP/1.1 connection that served a request before it
	// (client_retry's condition), and it was sent again once already.
	_reused:         bool,
	_retried:        bool,
	_cancelled:      bool,
	_error:          Error,
	_failure:        Client_Failure_Detail,
	_seen:           Client_H3_Seen,
}

Client_Exchange_State :: enum u8 {
	Idle,
	// Waiting for a TCP connection.
	Queued,
	HTTP1,
	H2,
	H3,
	Failed,
}

// What the caller of an HTTP/3 exchange can see, to tell whether a resume of
// its lane changed anything.
Client_H3_Seen :: struct {
	head, done: bool,
	bytes:      int,
	error:      Error,
}

// One TCP connection of a Client.
Client_Connection :: struct {
	stream:   Stream,
	state:    Client_Connection_State,
	h2:       H2_Client,
	exchange: ^Client_Exchange,
	// The dial's bound, then the close's.
	deadline: Deadline,
	// HTTP/1.1 exchanges the connection was given.
	served:   int,
	// When max_connection_duration ends the connection's life (zero: never),
	// and whether the client has acted on it.
	aged_at:  Deadline,
	retired:  bool,
}

Client_Connection_State :: enum u8 {
	Dialing,
	Idle,
	Busy,
	H2,
	Closing,
	Quiesce,
}

// Starts a client on task, the running task. With TLS task's on_cancel must
// be set (client_cancel). Nothing is dialed until the first request.
client_begin :: proc(c: ^Client, task: ^Task, config: Client_Config) -> Error {
	if c == nil || task == nil || task.runtime == nil {
		return General_Error.Invalid_Config
	}

	if c._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	settings, valid := client_config_resolve(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	_, secure := settings.dial.tls.?

	if secure && task.on_cancel == nil {
		return General_Error.Invalid_Config
	}

	c^ = {
		_runtime = task.runtime,
		_task    = task,
		_config  = settings,
		_secure  = secure,
	}

	c._alpn, c._alpn_count = server_alpn(settings.protocols)
	c._conns = make([dynamic]^Client_Connection, settings.allocator)
	c._exchanges = make([dynamic]^Client_Exchange, settings.allocator)
	c._self = c

	return {}
}

// One resume of the client's task, after its client_ calls: steps the
// HTTP/3 exchanges (falling back to TCP where the rule allows), the dials,
// the waiting requests and the HTTP/2 connection, closes what is done, and
// arms every wait: the Streams', the lanes' sockets and the deadlines. Return
// its result. .Yield when something the caller has not seen changed. .Done
// only after client_shutdown, once every exchange was destroyed and every
// connection closed.
client_resume :: proc(c: ^Client) -> Resume_Result {
	if !client_valid(c) {
		return .Done
	}

	if !owner_resume(c._task, "client_resume") {
		return .Done
	}

	client_enter(c)
	defer c._driven = false
	result := Resume_Result.Waiting
	changed := c._changed
	c._changed = false

	// HTTP/3 first: a lane without its socket yet arms sleep_until, which the
	// sleep_until_earlier calls that follow can only shorten.
	for x in c._exchanges {
		if x._state != .H3 {
			continue
		}

		before := client_h3_seen(x)
		step := h3_exchange_resume(&x._h3)

		if client_h3_retry(c, x) || client_h3_fallback(c, x) {
			changed = true
			continue
		}

		client_h3_extend(c, x)

		if x._state == .H3 && x._replay && x._error == nil {
			if h3_exchange_finish(&x._h3) != .Pending {
				x._replay = false
				changed = true
			}
		}

		if client_h3_seen(x) != before {
			changed = true
		}

		if step == .Yield {
			result = .Yield
		}
	}

	for conn in c._conns {
		if conn.state == .Dialing {
			step, finished := client_dial_step(c, conn)
			changed = changed || finished
			result = server_combine(result, step)
		}
	}

	if client_retire_aged(c) {
		changed = true
	}

	if client_assign_queued(c) {
		changed = true
	}

	for x in c._exchanges {
		if x._state == .HTTP1 && x._error == nil {
			result = server_combine(result, client_h1_wait(c, x))
		}
	}

	for x in c._exchanges {
		if x._state == .H2 && x._replay && x._error == nil {
			if h2_exchange_finish(&x._h2) != .Pending {
				x._replay = false
				changed = true
			}
		}
	}

	for i := 0; i < len(c._conns); {
		conn := c._conns[i]

		if step, gone := client_connection_step(c, conn); gone {
			client_connection_free(c, conn)
			ordered_remove(&c._conns, i)
			changed = true
			continue
		} else {
			result = server_combine(result, step)
		}

		i += 1
	}

	for x in c._exchanges {
		if client_retry(c, x) {
			// The request waits for a connection again: the next resume
			// gives it one.
			changed = true
		}
	}

	if c._dial_retry != {} && client_waiting(c) && !deadline_expired(c._runtime, c._dial_retry) {
		// The waiting requests are dialed for again then.
		if sleep_until_earlier(c._runtime, c._dial_retry) == nil {
			result = .Yield
		}
	}

	for x in c._exchanges {
		if x._state != .Queued || x._tcp_deadline == {} {
			continue
		}

		if deadline_expired(c._runtime, x._tcp_deadline) {
			client_exchange_fail(x, .Deadline_Exceeded)
			changed = true
		} else if sleep_until_earlier(c._runtime, x._tcp_deadline) == nil {
			result = .Yield
		}
	}

	if c._closing {
		if !c._drained && c._drain != {} && deadline_expired(c._runtime, c._drain) {
			c._drained = true
			for x in c._exchanges {
				client_exchange_cancel(x)
			}

			changed = true
		}

		if len(c._exchanges) == 0 && len(c._conns) == 0 {
			return .Done
		}

		if !c._drained &&
		   c._drain != {} &&
		   sleep_until_earlier(c._runtime, c._drain) == nil {
			result = .Yield
		}
	}

	if changed || c._changed {
		return .Yield
	}

	return result
}

// The task's on_cancel: fails every exchange with .Host_Cancelled, aborts every
// connection and drives them until they are quiescent. Return its result;
// then client_destroy (from on_done).
client_cancel :: proc(c: ^Client) -> Resume_Result {
	if !client_valid(c) {
		return .Done
	}

	if !owner_resume(c._task, "client_cancel") {
		return .Done
	}

	if !c._cancelled {
		c._cancelled = true
		for x in c._exchanges {
			client_exchange_cancel(x)
		}

		for conn in c._conns {
			if conn.state != .H2 {
				stream_abort(&conn.stream)
				conn.state = .Quiesce
			}
		}
	}

	result := Resume_Result.Done

	for conn in c._conns {
		if conn.state == .H2 {
			result = client_cancel_combine(result, h2_client_cancel(&conn.h2))
		} else {
			result = client_cancel_combine(result, stream_teardown(&conn.stream))
		}
	}

	return result
}

// Folds one connection's teardown result into client_cancel's: .Done once
// each is done, .Yield when any can progress now (.Yield, from
// stream_teardown or h2_client_cancel alike, arms no wait), else .Waiting.
client_cancel_combine :: proc(a, b: Resume_Result) -> Resume_Result {
	if a == .Yield || b == .Yield {
		return .Yield
	}

	if a == .Waiting || b == .Waiting {
		return .Waiting
	}

	return .Done
}

// Shuts the client down gracefully: no new request (client_exchange_begin is
// .Handle_Closed), idle connections close, the HTTP/2 connection sends GOAWAY, and
// what is still open at deadline (zero: none) is cancelled. client_resume
// returns .Done once every exchange was destroyed and every connection
// closed. A deadline of another runtime is .Invalid_Config, as
// client_exchange_begin refuses one, and shuts nothing down.
client_shutdown :: proc(c: ^Client, deadline: Deadline) -> Error {
	if !client_valid(c) {
		return .Not_Initialized
	}

	if !is_current_task(c._task) {
		return .Wrong_Task
	}

	if !deadline_valid(c._runtime, deadline) {
		return General_Error.Invalid_Config
	}

	client_enter(c)
	if c._closing {
		return {}
	}

	c._closing, c._drain = true, deadline
	for conn in c._conns {
		#partial switch conn.state {
		case .Idle:
			// Nothing in flight: the close costs at most the time until the
			// server's end.
			client_connection_close(c, conn, true)
		case .Dialing:
			stream_abort(&conn.stream)
			conn.state = .Quiesce
		case .H2:
			_ = h2_client_shutdown(&conn.h2, deadline)
		}
	}

	for x in c._exchanges {
		if x._state == .Queued {
			client_exchange_fail(x, .Handle_Closed)
		}
	}

	c._changed = true

	return {}
}

// Releases what the client holds. Call it from the task's on_done, after
// client_resume or client_cancel returned .Done. Exchanges not destroyed yet
// are detached: their connection or lane is released, every call on them
// returns .Handle_Closed (or their error), and the response head and trailers the
// caller already holds stay valid until client_exchange_destroy.
client_destroy :: proc(c: ^Client) {
	if c == nil || c._self != c {
		return
	}

	if !owner_or_idle(c._task, "client_destroy") {
		return
	}

	for x in c._exchanges {
		#partial switch x._state {
		case .HTTP1:
			// The connection goes with the client; the exchange keeps its
			// buffers, the head among them, for client_exchange_destroy.
			x._state = .Failed
		case .H3:
			// The lane goes back to the pool now; the head and trailers stay.
			h3_exchange_release(&x._h3)
			x._state = .Failed
		case .Queued, .Idle:
			x._state = .Failed
		}

		if x._error == nil {
			x._error = .Handle_Closed
		}

		x._client, x._conn = nil, nil
	}

	for conn in c._conns {
		client_connection_free(c, conn)
	}

	delete(c._conns)
	delete(c._exchanges)
	c^ = {}
}

// Settings of one exchange on a Client. The zero value is a valid exchange:
// every field selects the default named.
Client_Exchange_Config :: struct {
	// Bounds the whole exchange. Zero bounds it over HTTP/1.1 and HTTP/2 by
	// Client_Config.head_timeout (CLIENT_DEFAULT_TIMEOUT unless set) from
	// client_exchange_begin, or from the fallback after HTTP/3 failed, until
	// the final response head arrived, then not at all, so a long download
	// needs no deadline of its own; CLIENT_NO_DEADLINE bounds nothing, the
	// head's wait included. HTTP/3 bounds its attempt by CLIENT_H3_TIMEOUT
	// without a deadline (zero or CLIENT_NO_DEADLINE), until the head arrived,
	// then not at all. Whatever the deadline, Client_Config.body_idle_timeout
	// bounds the body's silence. An exchange past its bound fails with
	// .Deadline_Exceeded; a deadline of another runtime is .Invalid_Config.
	deadline: Deadline,
}

// Begins request on c. x is the caller's zeroed exchange. content_length is
// the body's length, -1 when unknown (HTTP/1.1 then sends it chunked; a GET
// or HEAD sends none); the body is
// pushed with client_exchange_write and ended with client_exchange_finish
// (also for a request without one). request.body and request.trailers must be
// empty; request is borrowed until client_exchange_destroy. config holds the
// exchange's settings (Client_Exchange_Config); its deadline bounds the whole
// exchange.
//
// The request then runs on HTTP/3 (see the file comment), on an HTTP/2
// stream, on an idle HTTP/1.1 connection, or waits for a connection: until
// then every call on x is .Pending. .Handle_Closed after client_shutdown;
// .Invalid_Config for a request no protocol can send; the URL's scheme must be
// https exactly when Client_Config.dial.tls is set (client_exchange_failure
// names .Insecure_URL for https over plain TCP, .Invalid_URL for http over
// TLS), while its host and port are sent as written and need not equal the
// dial target; .Capacity when it would wait while
// Client_Config.max_queued requests already do, or when every lane of
// h3_pool is held and the request may not go to TCP instead (a GET or HEAD
// without a body falls back, as after any HTTP/3 failure at begin).
//
// The request's connection-specific fields follow one rule on every
// protocol, applied here (RFC 9113 section 8.2.2, RFC 9114 section 4.2): Host
// and Content-Length, a Connection field of close or keep-alive members and
// Transfer-Encoding: chunked are taken out rather than refused (the exchange
// writes its own; close makes the HTTP/1.1 connection the request's last and
// is dropped over HTTP/2 and HTTP/3, as Go does); Keep-Alive,
// Proxy-Connection, Upgrade, another Connection member or Transfer-Encoding,
// and TE other than trailers are .Invalid_Config with
// client_exchange_failure .Reserved_Header; TE: trailers, Expect and Trailer
// go through.
client_exchange_begin :: proc(
	c: ^Client,
	x: ^Client_Exchange,
	request: ^HTTP_Request,
	content_length: i64 = -1,
	config: Client_Exchange_Config = {},
) -> Error {
	if x == nil || request == nil {
		return General_Error.Invalid_Config
	}

	if !client_valid(c) {
		return .Not_Initialized
	}

	if !is_current_task(c._task) {
		return .Wrong_Task
	}

	if x._self == x {
		return General_Error.Already_Initialized
	}

	deadline := config.deadline
	unbounded := deadline == CLIENT_NO_DEADLINE

	if content_length < -1 { return General_Error.Invalid_Config }
	if !unbounded && !deadline_valid(c._runtime, deadline) { return General_Error.Invalid_Config }
	if len(request.body) > 0 { return General_Error.Invalid_Config }
	if len(request.trailers) > 0 { return General_Error.Invalid_Config }

	client_enter(c)
	if c._cancelled {
		return .Host_Cancelled
	}

	if c._closing {
		return .Handle_Closed
	}

	url, parsed := http_api.url_parse(request.url)

	if parsed == nil && http_api.url_is_websocket(url) {
		// A WebSocket URL parses, but it is not an HTTP request.
		parsed = .Invalid_URL
	}

	if parsed == nil && url.secure && !c._secure {
		parsed = .Insecure_URL
	} else if parsed == nil && !url.secure && c._secure {
		parsed = .Invalid_URL
	}

	if parsed != nil {
		// client_exchange_failure(x).http says what is wrong with the URL.
		return client_begin_failed(x, General_Error.Invalid_Config, { http = parsed })
	}

	x^ = {
		_self           = x,
		_client         = c,
		_state          = .Queued,
		_request        = request,
		_content_length = content_length,
		_deadline       = {} if unbounded else deadline,
		_tcp_deadline   = {} if unbounded else client_tcp_deadline(c, deadline),
		_head_bound     = !unbounded && deadline == {},
	}

	if error, reason := client_request_map(c, x, request); error != nil {
		// client_exchange_failure(x).http says which field.
		return client_begin_failed(x, error, { http = reason })
	}

	if _, error := append(&c._exchanges, x); error != nil {
		client_request_unmap(x)
		x^ = {}
		return error
	}

	c._changed = true

	if .HTTP3 in c._config.protocols && url.secure {
		error := client_h3_begin(c, x)

		if error == nil {
			return {}
		}

		if !client_tcp_allowed(c, x, false) {
			failure := Client_Failure_Detail {
				protocol = .HTTP3,
				h3       = h3_exchange_detail(&x._h3, "client_exchange_begin"),
			}

			client_unregister(c, x)
			return client_begin_failed(x, error, failure)
		}

		x._failure.h3 = h3_exchange_detail(&x._h3, "client_exchange_begin")
		x._h3 = {}
		x._fell_back = true
	}

	// An HTTP/3-only client has dial.tls, so its URLs are https and went to
	// HTTP/3 above, which falls back only to TCP that the client speaks.
	assert(client_tcp(c))

	bound, error := client_assign(c, x)

	if error == nil && !bound && client_queue_full(c) {
		error = .Capacity
	}

	if error == nil && !bound {
		error = client_dial_more(c)
	}

	if error != nil {
		failure := x._failure
		client_unregister(c, x)
		return client_begin_failed(x, error, failure)
	}

	return {}
}

// Pushes a prefix of data as request body and returns its length.
// .Pending: the exchange takes nothing now (it waits for a connection, or the
// connection's buffer is full); the client yields when that changes.
client_exchange_write :: proc(x: ^Client_Exchange, data: []u8) -> (int, Error) {
	if error := client_exchange_check(x); error != nil {
		return 0, error
	}

	if x._cancelled {
		return 0, client_exchange_cancelled(x)
	}

	n: int
	error: Error
	switch x._state {
	case .Idle, .Failed:
		return 0, x._error if x._error != nil else internal_fault()
	case .Queued:
		return 0, .Pending
	case .HTTP1:
		if x._error != nil {
			return 0, x._error
		}

		n, error = h1_exchange_write(&x._h1, data)
	case .H2:
		n, error = h2_exchange_write(&x._h2, data)
	case .H3:
		n, error = h3_exchange_write(&x._h3, data)
	}

	if error != nil && error != .Pending && client_retry(x._client, x) {
		// Nothing of the body was taken: the caller pushes it again once
		// the request has its new connection.
		return 0, .Pending
	}

	x._written += i64(max(n, 0))

	return n, error
}

// Ends the request body, with trailers. HTTP/1.1 and HTTP/2 send trailers
// only after a body of unknown length (content_length -1); after one of a
// known length they return .Unsupported_Operation for them. .Pending: client_resume moves the body
// on; retry on a later resume.
client_exchange_finish :: proc(x: ^Client_Exchange, trailers: []HTTP_Header = nil) -> Error {
	if error := client_exchange_check(x); error != nil {
		return error
	}

	if x._cancelled {
		return client_exchange_cancelled(x)
	}

	error: Error
	switch x._state {
	case .Idle, .Failed:
		return x._error if x._error != nil else internal_fault()
	case .Queued:
		return .Pending
	case .HTTP1:
		if x._error != nil {
			return x._error
		}

		error = h1_exchange_finish(&x._h1, trailers)
	case .H2:
		error = h2_exchange_finish(&x._h2, trailers)
	case .H3:
		error = h3_exchange_finish(&x._h3, trailers)
	}

	if error != nil && error != .Pending && client_retry(x._client, x) {
		return .Pending
	}

	if error == nil {
		x._finished = true
		x._trailers = x._trailers || len(trailers) > 0
	}

	return error
}

// The final response head. .Pending before it arrived (the client yields when
// it does); the exchange's error once it failed. On HTTP/1.1, asked while the
// request body is still being pushed (before client_exchange_finish), it
// returns a final response the server sent early (the upload then stops: its
// writes return .EOF), and .Wrong_Phase while none arrived; the
// client sends the request head without waiting for the first write and
// yields when an early response arrives.
client_exchange_head :: proc(x: ^Client_Exchange) -> (Client_Response, Error) {
	if error := client_exchange_check(x); error != nil {
		return {}, error
	}

	if x._cancelled {
		return {}, client_exchange_cancelled(x)
	}

	switch x._state {
	case .Idle, .Failed:
		return {}, x._error if x._error != nil else internal_fault()
	case .Queued:
		return {}, .Pending
	case .HTTP1:
		if x._error != nil {
			return {}, x._error
		}

		head, error := h1_exchange_head(&x._h1)

		if error != nil {
			if error != .Pending && client_retry(x._client, x) {
				return {}, .Pending
			}

			return {}, error
		}

		return { .HTTP1, head.status, head.headers, head.content_length, head.coding }, {}
	case .H2:
		head, error := h2_exchange_head(&x._h2)

		if error != nil {
			if error != .Pending && client_retry(x._client, x) {
				return {}, .Pending
			}

			return {}, error
		}

		return { .HTTP2, head.status, head.headers, head.content_length, head.coding }, {}
	case .H3:
		head, error := h3_exchange_head(&x._h3)

		if error != nil {
			return {}, error
		}

		return { .HTTP3, head.status, head.headers, head.content_length, head.coding }, {}
	}

	return {}, internal_fault()
}

// Reads response body bytes, decoded when the response's coding is one the
// protocol's settings decode. .Pending: nothing yet; .EOF: the body
// ended; the exchange's error once it failed.
client_exchange_read :: proc(x: ^Client_Exchange, buffer: []u8) -> (int, Error) {
	if error := client_exchange_check(x); error != nil {
		return 0, error
	}

	if x._cancelled {
		return 0, client_exchange_cancelled(x)
	}

	switch x._state {
	case .Idle, .Failed:
		return 0, x._error if x._error != nil else internal_fault()
	case .Queued:
		return 0, .Pending
	case .HTTP1, .H2:
		if x._error != nil {
			return 0, x._error
		}

		n: int
		error: Error
		if x._state == .HTTP1 {
			n, error = h1_exchange_read(&x._h1, buffer)
		} else {
			n, error = h2_exchange_read(&x._h2, buffer)
		}

		if error != nil && error != .Pending && error != .EOF && client_retry(x._client, x) {
			return 0, .Pending
		}

		return n, error
	case .H3:
		return h3_exchange_read(&x._h3, buffer)
	}

	return 0, internal_fault()
}

// The response trailers once they arrived; nil before, without any, and on
// HTTP/1.1. They live until client_exchange_destroy.
client_exchange_trailers :: proc(x: ^Client_Exchange) -> []HTTP_Header {
	if x != nil &&
	   x._self == x &&
	   client_valid(x._client) &&
	   !owner_or_idle(x._client._task, "client_exchange_trailers") {
		return nil
	}

	if client_exchange_check(x) != nil || x._cancelled {
		return nil
	}

	#partial switch x._state {
	case .H2:
		return h2_exchange_trailers(&x._h2)
	case .H3:
		return h3_exchange_trailers(&x._h3)
	}

	return nil
}

// Abandons the exchange: its stream is reset (HTTP/2, HTTP/3) or its
// connection aborted when it is destroyed (HTTP/1.1), and later calls fail with
// .Host_Cancelled at once (a head or body not read yet is dropped). Destroy it
// afterwards as usual.
client_exchange_cancel :: proc(x: ^Client_Exchange) {
	if x == nil { return }
	if x._self != x { return }
	if x._client == nil { return }
	if !owner_or_idle(x._client._task, "client_exchange_cancel") { return }

	x._cancelled = true
	switch x._state {
	case .Idle, .Failed:
	case .Queued:
		client_exchange_fail(x, .Host_Cancelled)
	case .HTTP1:
		if x._error == nil {
			x._error = .Host_Cancelled
		}
	case .H2:
		h2_exchange_cancel(&x._h2)
	case .H3:
		h3_exchange_cancel(&x._h3)
	}

	x._client._changed = true
}

// Releases the exchange: an HTTP/1.1 connection goes back to the client when
// its exchange left it reusable and is closed otherwise, gracefully when the
// response was read to its end and aborted at once when it was not (a
// cancel, a timeout, a failure). A body the caller left unread is first
// drained from what already arrived, up to http1.max_drain_bytes, and the
// connection kept when that ends it; an HTTP/2 stream still open is reset; an
// HTTP/3 lane is given back. x is zero after it. Call it on the client's task
// or on no task (on_done); a call from another task panics (docs/errors.md,
// section 4).
client_exchange_destroy :: proc(x: ^Client_Exchange) {
	if x == nil || x._self != x {
		return
	}

	c := x._client

	if c != nil && (!client_valid(c) || !owner_or_idle(c._task, "client_exchange_destroy")) {
		return
	}

	#partial switch x._state {
	case .HTTP1:
		// A body the caller left unread is drained, when what arrived of it
		// ends it within max_drain_bytes, so the connection is kept.
		if x._error == nil && !x._cancelled && !h1_exchange_response_complete(&x._h1) {
			_ = h1_exchange_drain(&x._h1)
		}

		reusable := h1_exchange_reusable(&x._h1) && x._error == nil
		// Decided before the destroy clears the exchange: a response read to
		// its end closes gracefully; one given up on (a cancel, a timeout, a
		// failure, no response) is aborted, so its server stops sending at
		// once instead of being read and dropped for a second.
		linger := h1_exchange_response_complete(&x._h1) && x._error == nil && !x._cancelled
		h1_exchange_destroy(&x._h1)
		if conn := x._conn; conn != nil && c != nil {
			conn.exchange = nil
			if reusable && !c._closing && !c._cancelled && !client_aged(c, conn) {
				conn.state = .Idle
			} else {
				client_connection_close(c, conn, linger)
			}
		}
	case .H2:
		h2_exchange_destroy(&x._h2)
	case .H3:
		h3_exchange_destroy(&x._h3)
	}

	// What a detached exchange kept for its caller (client_destroy).
	if h1_exchange_valid(&x._h1) {
		h1_exchange_destroy(&x._h1)
	}

	if x._h3._self == &x._h3 {
		h3_exchange_release(&x._h3)
		h3_exchange_free(&x._h3)
	}

	if c != nil {
		client_unregister(c, x)
		c._changed = true
	}

	client_request_unmap(x)
	x^ = {}
}

// The protocol the exchange runs on; false while it waits for a connection or
// after it failed there.
client_exchange_protocol :: proc(x: ^Client_Exchange) -> (Protocol, bool) {
	if x == nil || x._self != x {
		return .HTTP1, false
	}

	if c := x._client; client_valid(c) && !owner_or_idle(c._task, "client_exchange_protocol") {
		return .HTTP1, false
	}

	#partial switch x._state {
	case .HTTP1:
		return .HTTP1, true
	case .H2:
		return .HTTP2, true
	case .H3:
		return .HTTP3, true
	}

	return .HTTP1, false
}

// on_wire: some of the request may have reached the server (a failed request
// is then not safely sent again); response_started: some of the response
// arrived.
client_exchange_sent :: proc(x: ^Client_Exchange) -> (on_wire: bool, response_started: bool) {
	if x == nil || x._self != x {
		return false, false
	}

	if c := x._client; client_valid(c) && !owner_or_idle(c._task, "client_exchange_sent") {
		return false, false
	}

	#partial switch x._state {
	case .HTTP1:
		return h1_exchange_sent(&x._h1)
	case .H2:
		return h2_exchange_sent(&x._h2)
	case .H3:
		if x._client == nil || !is_current_task(x._client._task) {
			return false, false
		}

		return h3_exchange_sent(&x._h3)
	}

	return false, false
}

// Why the exchange failed, its most specific cause (client_failure_cause): a
// budget's refusal, the body decoder's error, the HTTP-level reason, the
// HTTP/2 engine's error, the TLS failure behind the connection, else the
// Error its calls return. nil while it has not failed. Valid until
// client_exchange_destroy, after a failed begin too.
client_exchange_failure :: proc(x: ^Client_Exchange) -> Error {
	return client_failure_cause(client_exchange_detail(x, "client_exchange_failure"))
}

// The protocol the exchange last ran on when it failed (HTTP/3 for a begin
// whose HTTP/3 request failed without falling back); .HTTP1 while it has not
// failed.
client_exchange_failure_protocol :: proc(x: ^Client_Exchange) -> Protocol {
	return client_exchange_detail(x, "client_exchange_failure_protocol").protocol
}

// Why HTTP/3 failed when the request fell back to TCP (h3_exchange_failure's
// cause), nil when it did not fall back.
client_exchange_fallback_failure :: proc(x: ^Client_Exchange) -> Error {
	failure := client_exchange_detail(x, "client_exchange_fallback_failure")

	if failure.protocol == .HTTP3 {
		return nil
	}

	return h3_failure_cause(failure.h3)
}

// The code of the server's reset of the request (an H2_Error_Code for
// RST_STREAM or GOAWAY over HTTP/2, an HTTP/3 application error code over
// HTTP/3), zero when it did not reset it.
client_exchange_peer_code :: proc(x: ^Client_Exchange) -> u64 {
	failure := client_exchange_detail(x, "client_exchange_peer_code")
	#partial switch failure.protocol {
	case .HTTP2:
		return u64(failure.h2.peer_code)
	case .HTTP3:
		return failure.h3.peer_code
	}

	return 0
}

// True when the server did not process the request (HTTP/2's GOAWAY below its
// id or REFUSED_STREAM, HTTP/3's H3_REQUEST_REJECTED): it may be sent again.
// Over HTTP/2 and HTTP/3 the client already sent it again once when its
// caller had pushed no body octet (client_retry, client_h3_retry); this is
// that second failure.
client_exchange_not_processed :: proc(x: ^Client_Exchange) -> bool {
	failure := client_exchange_detail(x, "client_exchange_not_processed")
	#partial switch failure.protocol {
	case .HTTP2:
		return failure.h2.not_processed
	case .HTTP3:
		return failure.h3.not_processed
	}

	return false
}

client_exchange_detail :: proc(x: ^Client_Exchange, name: string) -> Client_Failure_Detail {
	if x == nil {
		return {}
	}

	if x._self != x {
		// A failed begin left only its failure.
		failure := x._failure
		failure.error = x._error
		return failure
	}

	if c := x._client; client_valid(c) && !owner_or_idle(c._task, name) {
		return {}
	}

	failure := x._failure
	failure.error = x._error
	#partial switch x._state {
	case .HTTP1:
		failure.protocol = .HTTP1
		h1 := &x._h1
		failure.http, failure.decode, failure.budget = h1._failure, h1._decode_failure,
			h1._budget_failure
		if failure.error == nil {
			failure.error = h1._error
		}
	case .H2:
		failure.protocol = .HTTP2
		failure.h2 = h2_exchange_detail(&x._h2, name)
		failure.http, failure.decode, failure.budget = failure.h2.http, failure.h2.decode,
			failure.h2.budget
		if failure.error == nil {
			failure.error = failure.h2.error
		}
	case .H3:
		failure.protocol = .HTTP3
		if x._client != nil && is_current_task(x._client._task) {
			failure.h3 = h3_exchange_detail(&x._h3, name)
		}

		failure.http, failure.decode = failure.h3.http, failure.h3.decode
		if failure.error == nil {
			failure.error = failure.h3.error
		}
	}

	if failure.tls == nil {
		#partial switch x._state {
		case .HTTP1, .H2:
			if conn := x._conn; conn != nil && x._client != nil {
				failure.tls = stream_tls_failure(&conn.stream)
			}
		}
	}

	if failure.tls == nil && failure.h3.client == .Certificate {
		// HTTP/3's handshake reports only that the certificate check failed.
		failure.tls = tls_api.Protocol_Error.Bad_Certificate
	}

	return failure
}

// ---------------------------------------------------------------------------

client_valid :: proc(c: ^Client) -> bool {
	return c != nil && c._self == c
}

// Fills the defaults of a configuration and checks it.
client_config_resolve :: proc(config: Client_Config) -> (Client_Config, bool) {
	result := config

	if result.protocols == {} {
		result.protocols = { .HTTP1, .HTTP2 }
	}

	if result.dial_timeout == 0 {
		result.dial_timeout = CLIENT_DEFAULT_DIAL_TIMEOUT
	}

	if result.head_timeout == 0 {
		result.head_timeout = CLIENT_DEFAULT_TIMEOUT
	}

	if result.max_connections == 0 {
		result.max_connections = CLIENT_DEFAULT_CONNECTIONS
	}

	if result.max_queued == 0 {
		result.max_queued = CLIENT_DEFAULT_MAX_QUEUED
	}

	idle, idle_valid := client_body_idle_resolve(result.body_idle_timeout)
	result.body_idle_timeout = idle
	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	// Each dial draws its own query IDs.
	result.dial.dns_ids = nil
	_, alpn := config.dial.tls.?

	if alpn {
		alpn = config.dial.tls.?.next_protos != nil
	}

	valid :=
		idle_valid &&
		config.dial.deadline == {} &&
		config.http1.deadline == {} &&
		config.http1.body_idle_timeout == 0 &&
		config.http2.body_idle_timeout == 0 &&
		!alpn &&
		result.dial.host != "" &&
		result.dial.port > 0 &&
		result.dial.port <= 65535 &&
		result.dial_timeout > 0 &&
		result.head_timeout > 0 &&
		result.max_connections > 0 &&
		result.max_queued > 0 &&
		result.max_connection_duration >= 0 &&
		result.dial.connect_attempt_delay >= 0 &&
		(.HTTP3 not_in result.protocols || result.h3_pool != nil) &&
		(.HTTP3 not_in result.protocols || config.dial.tls != nil)

	return result, valid
}

// A body_idle_timeout with its default filled: zero is
// CLIENT_DEFAULT_BODY_IDLE_TIMEOUT, CLIENT_BODY_IDLE_OFF stays (off), and any
// other negative value is invalid.
client_body_idle_resolve :: proc(timeout: time.Duration) -> (time.Duration, bool) {
	switch {
	case timeout == 0:
		return CLIENT_DEFAULT_BODY_IDLE_TIMEOUT, true
	case timeout == CLIENT_BODY_IDLE_OFF:
		return timeout, true
	case timeout < 0:
		return timeout, false
	}

	return timeout, true
}

// The first client_ call of a resume drives the Streams of the HTTP/1.1
// connections and the dials (an HTTP/2 connection drives its own), so TLS
// callbacks that completed since the last resume are seen.
client_enter :: proc(c: ^Client) {
	if c._driven {
		return
	}

	c._driven = true
	for conn in c._conns {
		if conn.state == .H2 {
			continue
		}

		if error := stream_drive(&conn.stream); error != nil && conn.state == .Idle {
			stream_abort(&conn.stream)
			conn.state = .Quiesce
		}
	}
}

// What every call on a cancelled exchange returns: the error it failed with
// before the cancel, else .Host_Cancelled, on every protocol.
client_exchange_cancelled :: proc(x: ^Client_Exchange) -> Error {
	return x._error if x._error != nil else .Host_Cancelled
}

client_exchange_check :: proc(x: ^Client_Exchange) -> Error {
	if x == nil || x._self != x {
		return .Not_Initialized
	}

	c := x._client

	if c == nil {
		return {}
	}

	if !client_valid(c) {
		// The client's memory was zeroed without client_destroy detaching x.
		return .Not_Initialized
	}

	if !is_current_task(c._task) {
		return .Wrong_Task
	}

	client_enter(c)

	return {}
}

// Whether requests may go over TCP at all.
client_tcp :: proc(c: ^Client) -> bool {
	return c._config.protocols & { .HTTP1, .HTTP2 } != {}
}

// Cleartext HTTP/2 with prior knowledge.
client_prior_knowledge :: proc(c: ^Client) -> bool {
	return !c._secure && c._config.protocols & { .HTTP1, .HTTP2 } == { .HTTP2 }
}

// Applies the one rule for a request's connection-specific fields at begin,
// so the outcome does not depend on the protocol the connection ends up on
// and never arrives after a nil begin. The rule is HTTP/2's and HTTP/3's
// (RFC 9113 section 8.2.2, RFC 9114 section 4.2; RFC 9110 section 7.6.1
// lists the fields): Host and Content-Length, which every protocol's exchange
// writes itself, are taken out silently; a Connection field whose members
// are all close or keep-alive, and Transfer-Encoding: chunked, are taken out
// too, a close member kept as the intent (the HTTP/1.1 exchange then sends
// Connection: close and its connection is not reused; over HTTP/2 and HTTP/3
// it is dropped); Keep-Alive, Proxy-Connection, Upgrade, any other Connection
// member or Transfer-Encoding, and TE with a value other than trailers are
// refused with .Invalid_Config and the reason .Reserved_Header. TE: trailers,
// Expect and Trailer go through on every protocol. Go's transport does the
// same (checkConnHeaders). Without a field to take out the request is used
// as given.
client_request_map :: proc(
	c: ^Client,
	x: ^Client_Exchange,
	request: ^HTTP_Request,
) -> (error: Error, reason: http.Error) {
	dropped := 0

	for header in request.headers {
		drop, close, refused := client_connection_field(header)

		if refused {
			return General_Error.Invalid_Config, http_api.HTTP_Error.Reserved_Header
		}

		if drop {
			dropped += 1
			x._close = x._close || close
		}
	}

	if dropped == 0 {
		return {}, {}
	}

	headers, allocation := make([]HTTP_Header, len(request.headers) - dropped, c._config.allocator)

	if allocation != nil {
		return allocation, allocation
	}

	at := 0

	for header in request.headers {
		if drop, _, _ := client_connection_field(header); !drop {
			headers[at] = header
			at += 1
		}
	}

	x._mapped = request^
	x._mapped.headers = headers
	x._mapped_headers, x._mapped_from = headers, c._config.allocator
	x._request = &x._mapped

	return {}, {}
}

// Whether client_request_map drops header, whether it asks to close, and
// whether it refuses the request.
client_connection_field :: proc(header: HTTP_Header) -> (drop, close, refused: bool) {
	switch {
	case http_api.ascii_equal_fold(
		header.name,
		"Host",
	), http_api.ascii_equal_fold(header.name, "Content-Length"):
		return true, false, false
	case http_api.ascii_equal_fold(header.name, "Transfer-Encoding"):
		chunked := http_api.ascii_equal_fold(http_api.trim_ows(header.value), "chunked")

		return chunked, false, !chunked
	case http_api.ascii_equal_fold(header.name, "Keep-Alive"),
	     http_api.ascii_equal_fold(header.name, "Proxy-Connection"),
	     http_api.ascii_equal_fold(header.name, "Upgrade"):
		return false, false, true
	case http_api.ascii_equal_fold(header.name, "TE"):
		return false, false, !http_api.ascii_equal_fold(http_api.trim_ows(header.value), "trailers")
	case http_api.ascii_equal_fold(header.name, "Connection"):
		rest := header.value

		for len(rest) > 0 {
			member := rest

			if comma := strings.index_byte(rest, ','); comma >= 0 {
				member, rest = rest[:comma], rest[comma + 1:]
			} else {
				rest = ""
			}

			member = http_api.trim_ows(member)
			switch {
			case member == "":
			case http_api.ascii_equal_fold(member, "close"):
				close = true
			case http_api.ascii_equal_fold(member, "keep-alive"):
			case:
				return false, false, true
			}
		}

		return true, close, false
	}

	return false, false, false
}

client_request_unmap :: proc(x: ^Client_Exchange) {
	if x._mapped_headers != nil {
		delete(x._mapped_headers, x._mapped_from)
	}

	x._mapped_headers, x._mapped = nil, {}
}

client_unregister :: proc(c: ^Client, x: ^Client_Exchange) {
	for item, i in c._exchanges {
		if item == x {
			ordered_remove(&c._exchanges, i)
			return
		}
	}
}

client_exchange_fail :: proc(x: ^Client_Exchange, error: Error) {
	if x._error == nil {
		x._error = error
	}

	if x._state == .Queued && x._failure.tls == nil && x._client != nil {
		x._failure.tls = x._client._dial_tls
	}

	x._state = .Failed
	x._conn = nil
}

// A client_exchange_begin that failed: x is zero but keeps its failure,
// which client_exchange_failure returns.
client_begin_failed :: proc(
	x: ^Client_Exchange,
	error: Error,
	failure: Client_Failure_Detail,
) -> Error {
	if x._self == x {
		client_request_unmap(x)
	}

	x^ = {
		_error   = error,
		_failure = failure,
	}

	return error
}

// The deadline a request keeps over HTTP/1.1 and HTTP/2 until its head: the
// caller's, or the client's head_timeout from now.
client_tcp_deadline :: proc(c: ^Client, deadline: Deadline) -> Deadline {
	if deadline != {} {
		return deadline
	}

	return deadline_after(c._runtime, c._config.head_timeout)
}

// ---- Retry ----

// The methods RFC 9110 section 9.2.2 calls idempotent (of those
// HTTP_Method has): sending one twice has the effect of sending it once.
client_method_idempotent :: proc(method: http.Method) -> bool {
	#partial switch method {
	case .GET, .HEAD, .OPTIONS, .PUT, .DELETE:
		return true
	}

	return false
}

// Whether a failed request may be sent once more on another connection,
// because the server cannot have processed it, as Go's Transport decides
// (shouldRetryRequest): the caller pushed no body octet yet (a body is
// pushed, not rewound, so only one the caller has not begun can be pushed
// again), it was not cancelled, not retried before, and the client still
// takes requests; and
//
// - HTTP/1.1: an idempotent method on a connection that served a request
//   before, failed by a write error, or by the end or a reset of the
//   connection before any response octet arrived: the server closed the
//   idle connection as the request went out (RFC 9112 section 9.3.1). A
//   new connection's failure is never retried, nor a timeout;
// - HTTP/2: any method the server refused (REFUSED_STREAM) or left past its
//   GOAWAY's last stream ID, and no response head, 1xx included, arrived: not
//   processed (RFC 9113 section 8.7).
client_retry_allowed :: proc(c: ^Client, x: ^Client_Exchange) -> bool {
	if c == nil { return false }
	if x._retried { return false }
	if x._cancelled { return false }
	if x._error != nil { return false }
	if x._written > 0 { return false }
	if x._trailers { return false }
	if c._closing { return false }
	if c._cancelled { return false }

	#partial switch x._state {
	case .HTTP1:
		h1 := &x._h1

		return(
			h1_exchange_valid(h1) &&
			h1._error != nil &&
			x._reused &&
			!h1._response_started &&
			!h1._early &&
			h1._body_sent == 0 &&
			(h1._failure == .IO_Failed || h1._failure == .Unexpected_EOF) &&
			client_method_idempotent(x._request.method) \
		)
	case .H2:
		h2 := &x._h2

		return h2._self == h2 && h2._error != nil && !h2._started && h2._failure.not_processed
	}

	return false
}

// Sends a failed request once more when client_retry_allowed says it may:
// its exchange is released (an HTTP/1.1 connection aborted), and the request
// waits for a connection again, with its deadline, to be finished again if
// its caller finished it. True when it did.
client_retry :: proc(c: ^Client, x: ^Client_Exchange) -> bool {
	if !client_retry_allowed(c, x) {
		return false
	}

	#partial switch x._state {
	case .HTTP1:
		h1_exchange_destroy(&x._h1)
		if conn := x._conn; conn != nil {
			conn.exchange = nil
			client_connection_close(c, conn, false)
		}
	case .H2:
		h2_exchange_destroy(&x._h2)
	}

	x._conn = nil
	x._retried = true
	x._reused = false
	x._replay = x._finished
	x._state = .Queued
	c._changed = true

	return true
}

// ---- HTTP/3 ----

// The HTTP/3 attempt's deadline: half of what remains of the request's.
client_h3_deadline :: proc(r: ^Runtime, deadline: Deadline) -> Deadline {
	if deadline == {} {
		return deadline_after(r, CLIENT_H3_TIMEOUT)
	}

	remaining := time.Duration(deadline.at - deadline_after(r, 0).at)

	if remaining <= 0 {
		return deadline
	}

	return deadline_after(r, remaining / 2)
}

// The HTTP/3 attempt's deadline for x. Half of what remains is kept for TCP
// only when x may go there (client_tcp_allowed): a request that cannot (a
// client without TCP, a body the caller already pushed) would otherwise fail
// at half the deadline its caller gave, with the other half unused. Without
// a caller's deadline the attempt has CLIENT_H3_TIMEOUT.
client_h3_attempt_deadline :: proc(c: ^Client, x: ^Client_Exchange) -> Deadline {
	if x._deadline == {} || client_tcp_allowed(c, x, false) {
		return client_h3_deadline(c._runtime, x._deadline)
	}

	return x._deadline
}

// The request's whole deadline for an HTTP/3 attempt that kept half of it
// for TCP, once it can no longer go there (its request reached the wire, or
// client_tcp_allowed refuses it otherwise): from then on the deadline the
// caller passed bounds the exchange, body included, as client_exchange_begin
// says. Without this a download running well over HTTP/3 failed at half that
// deadline.
client_h3_extend :: proc(c: ^Client, x: ^Client_Exchange) {
	if x._state != .H3 || !x._h3_halved {
		return
	}

	on_wire, _ := h3_exchange_sent(&x._h3)

	if client_tcp_allowed(c, x, on_wire) {
		return
	}

	x._h3_halved = false
	h3_exchange_deadline(&x._h3, x._deadline)
}

client_h3_begin :: proc(c: ^Client, x: ^Client_Exchange) -> Error {
	dial := c._config.dial
	dial.deadline = client_h3_attempt_deadline(c, x)
	x._h3_halved = x._deadline != {} && dial.deadline != x._deadline
	if options, secure := dial.tls.?; secure {
		options.next_protos = nil
		dial.tls = options
	}

	if error := h3_exchange_begin(
		c._config.h3_pool,
		&x._h3,
		c._task,
		x._request,
		x._content_length,
		dial,
	); error != nil {
		return error
	}

	x._h3._idle_timeout = c._config.body_idle_timeout
	// Without a caller's deadline the attempt's is CLIENT_H3_TIMEOUT, and it
	// bounds the request until its head only.
	x._h3._head_bound = x._deadline == {}
	x._state = .H3
	x._seen = client_h3_seen(x)

	return {}
}

// Whether a request HTTP/3 ended without a response may be sent over TCP
// instead: by surf's rule (client_fallback_allowed), or because the server
// cannot have processed it and its body can be sent again. A request the
// server rejected (H3_REQUEST_REJECTED, or above its GOAWAY's id: http3
// Client_Error.Request_Rejected), or one none of which reached the wire, was
// not processed (RFC 9114 sections 4.1.1 and 5.2), whatever its method; its
// body can be sent again while the caller pushed none of it and finished it
// without trailers. Every path to TCP asks this, and the HTTP/3 attempt keeps
// half its deadline while it holds (client_h3_attempt_deadline).
client_tcp_allowed :: proc(c: ^Client, x: ^Client_Exchange, on_wire: bool) -> bool {
	if client_fallback_allowed(c, x, on_wire) {
		return true
	}

	// The HTTP/3 exchange's failure, or the one a retry kept when its new
	// exchange could not begin (client_h3_retry).
	rejected :=
		x._h3._failure.client == .Request_Rejected ||
		x._failure.h3.client == .Request_Rejected
	replayable := x._written == 0 && !x._trailers

	return client_tcp_open(c, x) && (rejected || !on_wire) && replayable
}

// surf's rule for sending a request again over TCP after HTTP/3 failed: a
// GET or HEAD without a body or trailers, none of it on the wire. A request
// without a caller's deadline gets head_timeout afresh for TCP
// (client_h3_fallback), so its first one having passed does not refuse it.
client_fallback_allowed :: proc(c: ^Client, x: ^Client_Exchange, on_wire: bool) -> bool {
	method := x._request.method

	return(
		!on_wire &&
		(method == .GET || method == .HEAD) &&
		x._content_length <= 0 &&
		x._written == 0 &&
		!x._trailers &&
		client_tcp_open(c, x) \
	)
}

// Whether TCP can take x at all: the client speaks it and is not closing,
// x was not cancelled, has not fallen back before, and has time left.
client_tcp_open :: proc(c: ^Client, x: ^Client_Exchange) -> bool {
	return(
		!x._cancelled &&
		!x._fell_back &&
		!c._cancelled &&
		!c._closing &&
		client_tcp(c) &&
		(x._head_bound || !deadline_expired(c._runtime, x._tcp_deadline)) \
	)
}

// Why client_h3_retry may send an HTTP/3 request again: the server rejected
// it (H3_REQUEST_REJECTED, or above its GOAWAY's id), or the lane it went out
// on was lost before the server acknowledged any of it (lane_lost). After a
// lost lane, a request that never left the client goes again whatever its
// method, since the server cannot have read it (RFC 9114 section 4.1.1);
// one that left goes again only for an idempotent method, since an
// acknowledgement can be lost after the server read the request (RFC 9110
// section 9.2.2). The pool decides the same (pool_exchange_retry_allowed).
client_h3_retry_cause :: proc(x: ^Client_Exchange) -> bool {
	assert(x != nil)
	failure := &x._h3._failure

	if failure.client == .Request_Rejected {
		return true
	}

	if !failure.lane_lost {
		return false
	}

	if !x._h3._on_wire {
		return true
	}

	return client_method_idempotent(x._request.method)
}

// After a resume of an HTTP/3 exchange: a request the server did not
// process (H3_REQUEST_REJECTED, or above its GOAWAY's id), or one whose lane
// was lost before the server could have read it (client_h3_retry_cause), is
// sent once more,
// as HTTP/2's are (client_retry_allowed), when its caller pushed no body
// octet and no response head, 1xx included, arrived: RFC 9114 section 4.1.1
// lets such a request be treated "as though [it] had never been sent at
// all", and section 5.2 says the same of one
// above a GOAWAY. It goes to the pool again, which opens a new lane when the
// old one is going away. When HTTP/3 cannot begin it goes to TCP when
// client_tcp_allowed says so, as after any HTTP/3 failure; otherwise it fails
// with the error of that begin. True when it was
// sent again (or failed trying).
client_h3_retry :: proc(c: ^Client, x: ^Client_Exchange) -> bool {
	h3 := &x._h3

	if h3._error == nil { return false }
	if h3._head || h3._started { return false }
	if !client_h3_retry_cause(x) { return false }
	if x._retried { return false }
	if x._cancelled { return false }
	if x._error != nil { return false }
	if x._written > 0 { return false }
	if x._trailers { return false }
	if c._closing { return false }
	if c._cancelled { return false }

	failure := h3_exchange_detail(h3, "client_exchange_begin")
	on_wire, _ := h3_exchange_sent(h3)
	h3_exchange_destroy(h3)
	x._retried = true
	x._replay = x._finished
	if error := client_h3_begin(c, x); error != nil {
		x._h3 = {}
		x._failure.h3 = failure
		if client_tcp_allowed(c, x, on_wire) {
			client_queue_for_tcp(c, x)
		} else {
			client_exchange_fail(x, error)
		}
	}

	return true
}

// Queues a request that HTTP/3 ended without a response for a TCP
// connection: the one fallback it gets, replayed as finished when its caller
// finished it. Without a caller's deadline, head_timeout bounds the TCP
// attempt from here: HTTP/3 may have spent its own (a UDP path that drops
// everything, a server slow to reject), which would leave the fallback no
// time at all.
client_queue_for_tcp :: proc(c: ^Client, x: ^Client_Exchange) {
	x._fell_back = true
	x._replay = x._finished
	x._state = .Queued
	if x._head_bound {
		x._tcp_deadline = client_tcp_deadline(c, {})
	}
}

// After a resume of an HTTP/3 exchange: when it failed and the rule allows,
// it ends and the request waits for a TCP connection. True when it fell back.
client_h3_fallback :: proc(c: ^Client, x: ^Client_Exchange) -> bool {
	h3 := &x._h3

	if h3._error == nil || h3._error == .Host_Cancelled || h3._head {
		return false
	}

	on_wire, _ := h3_exchange_sent(h3)

	if !client_tcp_allowed(c, x, on_wire) {
		return false
	}

	x._failure.h3 = h3_exchange_detail(h3, "client_exchange_begin")
	h3_exchange_destroy(h3)
	client_queue_for_tcp(c, x)

	return true
}

client_h3_seen :: proc(x: ^Client_Exchange) -> Client_H3_Seen {
	h3 := &x._h3

	return {
		head = h3._head,
		done = h3._state == .Done || h3._in_end,
		bytes = h3._in_n - h3._in_at,
		error = h3._error,
	}
}

// ---- TCP ----

// Puts a waiting request on a connection: a free HTTP/2 stream, else an idle
// HTTP/1.1 connection. bound is false when none can take it now.
client_assign :: proc(c: ^Client, x: ^Client_Exchange) -> (bound: bool, error: Error) {
	request := x._request

	for conn in c._conns {
		if conn.state != .H2 || client_aged(c, conn) || !h2_client_can_open(&conn.h2) {
			continue
		}

		begun := h2_exchange_begin(&conn.h2, &x._h2, request, x._content_length, x._tcp_deadline)

		switch begun {
		case nil:
			x._h2._deadline_head = x._head_bound
			x._state, x._conn = .H2, conn
			x._reused = false
			return true, {}
		case .Pending, .Handle_Closed, .Capacity:
			continue
		}

		x._failure.protocol, x._failure.http = .HTTP2, x._h2._failure.http
		return false, begun
	}

	for conn in c._conns {
		if conn.state != .Idle {
			continue
		}

		if client_aged(c, conn) {
			client_connection_close(c, conn, true)
			continue
		}

		if x._retried && conn.served > 0 {
			// A retry goes to a connection that has served nothing yet: the
			// server may be closing every idle one.
			continue
		}

		if client_stale(conn) {
			stream_abort(&conn.stream)
			conn.state = .Quiesce
			continue
		}

		config := c._config.http1
		config.close = config.close || x._close
		config.deadline = x._tcp_deadline
		config.body_idle_timeout = c._config.body_idle_timeout
		length := x._content_length

		if length == -1 && !http_api.request_body_allowed(request.method) {
			length = 0
		}

		if begun := h1_exchange_begin(&x._h1, c._task, &conn.stream, request, length, config);
		   begun != nil {
			return false, begun
		}

		x._h1._deadline_head = x._head_bound
		x._reused = conn.served > 0
		conn.served += 1
		conn.state, conn.exchange = .Busy, x
		x._state, x._conn = .HTTP1, conn
		return true, {}
	}

	return false, {}
}

// Binds the waiting requests to the connections that can take them and dials
// for the rest. True when any request changed.
client_assign_queued :: proc(c: ^Client) -> bool {
	changed := false
	waiting := 0

	for x in c._exchanges {
		if x._state != .Queued {
			continue
		}

		bound, error := client_assign(c, x)

		if error != nil {
			client_exchange_fail(x, error)
			changed = true
		} else if bound {
			changed = true
		} else {
			waiting += 1
		}
	}

	if waiting > 0 {
		if error := client_dial_more(c); error != nil {
			client_fail_queued(c, error)
			changed = true
		}
	}

	return changed
}

// Dials as many connections as the waiting requests need and the limits allow.
client_dial_more :: proc(c: ^Client) -> Error {
	waiting, dialing, alive, h2 := 0, 0, 0, false

	for x in c._exchanges {
		if x._state == .Queued {
			waiting += 1
		}
	}

	for conn in c._conns {
		#partial switch conn.state {
		case .Dialing:
			dialing += 1
			alive += 1
		case .Idle, .Busy:
			alive += 1
		case .H2:
			// Only a connection that still takes new streams (one that is
			// merely full does) holds the requests back. One draining after a
			// GOAWAY, closing or failed stays until its exchanges finish,
			// while a replacement is dialed.
			if h2_client_open_allowed(&conn.h2) {
				h2 = true
			}
		}
	}

	for waiting > dialing {
		if alive >= c._config.max_connections && client_retry_waiting(c) && client_shed_served(c) {
			// A retry takes no connection that served a request before:
			// one of those, idle, gives its place to a new one.
			alive -= 1
		}

		if c._closing { break }
		if c._cancelled { break }
		if !client_tcp(c) { break }
		if h2 { break }
		if alive >= c._config.max_connections { break }

		if c._dial_retry != {} && !deadline_expired(c._runtime, c._dial_retry) {
			// A dial failed a moment ago: client_resume wakes at _dial_retry.
			break
		}

		if dialing > 0 && !c._known {
			// The first connection tells whether the origin speaks HTTP/2.
			break
		}

		if error := client_dial(c); error != nil {
			return error
		}

		dialing += 1
		alive += 1
	}

	return {}
}

client_dial :: proc(c: ^Client) -> Error {
	conn, allocation := new(Client_Connection, c._config.allocator)

	if allocation != nil {
		return allocation
	}

	dial := c._config.dial
	dial.deadline = deadline_after(c._runtime, c._config.dial_timeout)
	if options, secure := dial.tls.?; secure {
		options.next_protos = c._alpn[:c._alpn_count]
		dial.tls = options
	}

	if dial.stream.allocator.procedure == nil {
		dial.stream.allocator = c._config.allocator
	}

	if error := dial_begin(&conn.stream, c._task, dial); error != nil {
		free(conn, c._config.allocator)
		return error
	}

	conn.state = .Dialing
	conn.deadline = dial.deadline
	if _, error := append(&c._conns, conn); error != nil {
		stream_abort(&conn.stream)
		stream_destroy(&conn.stream)
		free(conn, c._config.allocator)
		return error
	}

	return {}
}

// Advances a dial. finished: it connected or failed.
client_dial_step :: proc(
	c: ^Client,
	conn: ^Client_Connection,
) -> (
	result: Resume_Result,
	finished: bool,
) {
	error := dial_finish(&conn.stream)

	if error == .Pending {
		waited := stream_wait(&conn.stream, false, false, {})

		switch waited {
		case .Pending:
			return .Waiting, false
		case nil:
			return .Yield, false
		}

		error = waited
	}

	if error == nil {
		client_dial_succeeded(c)
		if c._config.max_connection_duration > 0 {
			conn.aged_at = deadline_after(c._runtime, c._config.max_connection_duration)
		}

		if conn.stream.protocol == ALPN_H2 || client_prior_knowledge(c) {
			config := c._config.http2
			config.body_idle_timeout = c._config.body_idle_timeout
			if config.allocator.procedure == nil {
				config.allocator = c._config.allocator
			}

			error = h2_client_begin(&conn.h2, c._task, &conn.stream, config)
			if error == nil {
				conn.state = .H2
				return .Yield, true
			}

		} else if .HTTP1 in c._config.protocols {
			conn.state = .Idle
			return .Yield, true
		} else {
			error = .Unsupported_Operation
		}
	}

	// The dial failed: the requests waiting for it fail too, unless another
	// connection may still serve them, with the TLS failure behind it.
	tls := stream_tls_failure(&conn.stream)
	stream_abort(&conn.stream)
	conn.state = .Quiesce
	client_dial_failed(c, conn, error, tls)

	return .Yield, true
}

// After a dial succeeded: the origin is known to answer, the failures in a
// row and their pause end, and the last dial's TLS failure no longer says
// why a queued request fails (client_exchange_fail): the connection that
// serves the queue from now on had none.
client_dial_succeeded :: proc(c: ^Client) {
	c._known = true
	c._dial_failures, c._dial_retry = 0, {}
	c._dial_tls = nil
}

// After a dial failed: the waiting requests fail with it unless another
// connection may still take them (one dialing, an HTTP/1.1 connection, an
// HTTP/2 connection that takes new streams; not one draining after a GOAWAY).
// When they keep waiting, the next dial waits CLIENT_DIAL_RETRY, doubled for
// each failure in a row, so an origin that refuses connections is not dialed
// again in a loop while those connections live.
client_dial_failed :: proc(c: ^Client, conn: ^Client_Connection, error: Error, tls: TLS_Error) {
	c._dial_failures += 1
	others := false

	for other in c._conns {
		if other == conn {
			continue
		}

		#partial switch other.state {
		case .Dialing, .Idle, .Busy:
			others = true
		case .H2:
			if h2_client_open_allowed(&other.h2) {
				others = true
			}
		}
	}

	if !others {
		client_fail_queued(c, error, tls)
		c._dial_retry = {}
		return
	}

	if tls != nil {
		// Another connection may still take the queued requests; should they
		// fail, this TLS failure says why the dial did.
		c._dial_tls = tls
	}

	pause := CLIENT_DIAL_RETRY

	for _ in 1 ..< min(c._dial_failures, 8) {
		pause *= 2
	}

	c._dial_retry = deadline_after(c._runtime, min(pause, CLIENT_DIAL_RETRY_MAX))
}

// Whether max_connection_duration has ended the connection's life.
client_aged :: proc(c: ^Client, conn: ^Client_Connection) -> bool {
	return conn.aged_at != {} && deadline_expired(c._runtime, conn.aged_at)
}

// Acts on max_connection_duration: an aged idle HTTP/1.1 connection closes
// (a busy one closes when its exchange is destroyed, client_exchange_destroy)
// and an aged HTTP/2 connection shuts down: GOAWAY, no new stream, the close
// once its streams ended. Arms the wake for the next connection to age.
// True when a connection changed.
client_retire_aged :: proc(c: ^Client) -> bool {
	changed := false

	for conn in c._conns {
		if conn.aged_at == {} || conn.retired {
			continue
		}

		if !client_aged(c, conn) {
			if sleep_until_earlier(c._runtime, conn.aged_at) == nil {
				// It passed meanwhile: the next resume retires it.
				changed = true
			}

			continue
		}

		#partial switch conn.state {
		case .Idle:
			conn.retired = true
			client_connection_close(c, conn, true)
			changed = true
		case .Busy:
			conn.retired = true
		case .H2:
			conn.retired = true
			_ = h2_client_shutdown(&conn.h2, {})
			changed = true
		}
	}

	return changed
}

// A retried request waits for a TCP connection.
client_retry_waiting :: proc(c: ^Client) -> bool {
	for x in c._exchanges {
		if x._state == .Queued && x._retried {
			return true
		}
	}

	return false
}

// Closes one idle HTTP/1.1 connection that served a request before, so a
// retry may dial in its place. False when there is none.
client_shed_served :: proc(c: ^Client) -> bool {
	for conn in c._conns {
		if conn.state == .Idle && conn.served > 0 {
			client_connection_close(c, conn, true)
			return true
		}
	}

	return false
}

// More requests wait for a TCP connection than max_queued allows: the one
// just queued is refused. Requests a retry or an HTTP/3 fallback queued again
// were admitted before and are not refused.
client_queue_full :: proc(c: ^Client) -> bool {
	queued := 0

	for x in c._exchanges {
		if x._state == .Queued {
			queued += 1
		}
	}

	return queued > c._config.max_queued
}

// Some request waits for a TCP connection.
client_waiting :: proc(c: ^Client) -> bool {
	for x in c._exchanges {
		if x._state == .Queued {
			return true
		}
	}

	return false
}

client_fail_queued :: proc(c: ^Client, error: Error, tls: TLS_Error = nil) {
	for x in c._exchanges {
		if x._state == .Queued {
			if x._error == nil && x._failure.tls == nil {
				x._failure.tls = tls
			}

			client_exchange_fail(x, error)
		}
	}
}

// An idle HTTP/1.1 connection the server closed or wrote to: not reused.
client_stale :: proc(conn: ^Client_Connection) -> bool {
	probe, error := probe_stream(conn.stream._socket)

	return error != nil || probe != .Empty
}

// Arms the wait of an HTTP/1.1 exchange's Stream for what it needs next, and
// finishes a request that fell back from HTTP/3 after its caller finished it.
client_h1_wait :: proc(c: ^Client, x: ^Client_Exchange) -> Resume_Result {
	h1 := &x._h1

	if x._replay {
		error := h1_exchange_finish(h1)

		if error != .Pending {
			x._replay = false
			c._changed = true
		}
	}

	if !h1_exchange_valid(h1) || h1._error != nil {
		return .Waiting
	}

	complete := h1._have_head && h1._body_done && (!h1._decoding || h1._decoded_done)
	sending := !h1._request_finished && !h1._early
	idle := sending && !h1._want_read && !h1._want_write && h1._out_at == h1._out_used

	if complete || (idle && !h1_exchange_body_pending(h1)) {
		// Nothing to wait for: the response is in, or the caller pushed its
		// whole body and has not finished the request yet.
		return .Waiting
	}

	// While the caller has not pushed the rest of its body, h1_exchange_wait
	// sends the head if it has not gone out and waits for an early final
	// response, which client_exchange_head then returns.
	error := h1_exchange_wait(h1)

	switch error {
	case .Pending:
		return .Waiting
	case nil:
		return .Yield
	}

	// The Stream cannot be waited on: the exchange fails with its error (its
	// calls return it) and its owner is told once.
	h1_exchange_fail(h1, error, h1_io_failure(error))
	c._changed = true

	return .Yield
}

// Steps a connection that is not dialing. gone: it is closed and quiescent
// (or its HTTP/2 connection finished) and may be freed.
client_connection_step :: proc(
	c: ^Client,
	conn: ^Client_Connection,
) -> (
	result: Resume_Result,
	gone: bool,
) {
	switch conn.state {
	case .Dialing, .Idle, .Busy:
		return .Waiting, false
	case .H2:
		step := h2_client_resume(&conn.h2)

		if step == .Done {
			for x in c._exchanges {
				if x._conn == conn {
					x._conn = nil
				}
			}

			return .Yield, true
		}

		return step, false
	case .Closing:
		error := stream_close(&conn.stream, conn.deadline)

		if error == .Pending {
			waited, failed := server_stream_wait(c._runtime, &conn.stream)

			if failed == nil {
				return waited, false
			}

			// The close cannot be waited for: abort it.
			stream_abort(&conn.stream)
		}

		conn.state = .Quiesce
		fallthrough
	case .Quiesce:
		torn := stream_teardown(&conn.stream)

		if torn == .Done {
			return .Yield, true
		}

		return torn, false
	}

	return .Waiting, false
}

// Closes an HTTP/1.1 connection: gracefully with linger (stream_close, which
// reads out what the server still sends for up to a second), at once without
// it (stream_abort), for a connection whose response was not read to its end.
client_connection_close :: proc(c: ^Client, conn: ^Client_Connection, linger: bool) {
	conn.exchange = nil
	if linger {
		conn.state = .Closing
		conn.deadline = deadline_after(c._runtime, CLIENT_CLOSE_TIMEOUT)
	} else {
		stream_abort(&conn.stream)
		conn.state = .Quiesce
	}

	c._changed = true
}

client_connection_free :: proc(c: ^Client, conn: ^Client_Connection) {
	h2_client_destroy(&conn.h2)
	stream_destroy(&conn.stream)
	free(conn, c._config.allocator)
}

// A timer of the peer's progress, the clients' body idle bound
// (body_idle_timeout): it runs while armed, measured on an
// http.Rate_Account without a rate, as the servers' rules are. Each check
// charges the time since the last one, at most http.RATE_TICK, and the task
// waits a tick at most between checks: on time that changes nothing, and a
// check that comes late because the client task was not running (the host
// did not schedule it, another task held its worker) charges one tick, not
// the time the client lost while the server's bytes waited in the socket.
Idle_Clock :: struct {
	account: http.Rate_Account,
	limit:   time.Duration,
	armed:   bool,
}

// Starts the clock unless it runs.
idle_clock_arm :: proc(c: ^Idle_Clock, r: ^Runtime, limit: time.Duration) {
	if c.armed {
		return
	}

	c^ = { limit = limit, armed = true }
	http.rate_begin(&c.account, 0, 0)
	http.rate_tick(&c.account, deadline_after(r, 0).at, true)
}

// Stops the clock: the peer moved.
idle_clock_stop :: proc(c: ^Idle_Clock) {
	c^ = {}
}

// Checks the clock now: true once the limit was charged.
idle_clock_expired :: proc(c: ^Idle_Clock, r: ^Runtime) -> bool {
	if !c.armed {
		return false
	}

	http.rate_tick(&c.account, deadline_after(r, 0).at, true)
	return c.account.charged >= c.limit
}

// When the clock must be checked next: a tick on, or where the limit is
// reached if sooner; zero when it does not run.
idle_clock_deadline :: proc(c: ^Idle_Clock, r: ^Runtime) -> Deadline {
	if !c.armed {
		return {}
	}

	return deadline_after(
		r,
		max(min(c.limit - c.account.charged, http.RATE_TICK), time.Millisecond),
	)
}
