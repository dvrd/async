package async

// The HTTP/2 server facade: one HTTP/2 connection over a Stream (transport.odin),
// driven by the task that owns the Stream. The sans-IO engine (http/v2) does
// the protocol; this file reads and writes the Stream, pumps the engine's
// events, runs a handler per request and arms exactly the waits the connection
// needs, so an idle connection costs nothing until a byte, a deadline or a
// wake arrives.
//
// Saba's driver polled every 1 ms because its per-request pseudo-tasks could not be woken. Here
// every wake targets the connection's own task.
//
// Lifetime, for one connection:
//
// - The task that owns the Stream calls h2_server_begin once the Stream is open
//   (accept_tcp, or accept_tls_finish with ALPN "h2"), then h2_server_resume on
//   every resume and returns its result. Its on_cancel returns
//   h2_server_cancel(s); its on_done calls h2_server_destroy(s), then
//   stream_destroy.
// - Never copy or move an H2_Server after h2_server_begin.
// - The handler, every h2_ call and every tunnel step run only on the
//   connection task. Work done elsewhere hands its result back by waking that
//   task (h2_request_defer, or h2_server_shutdown for the connection).

import "base:intrinsics"
import "core:crypto"
import "core:mem"
import "core:strconv"
import "core:time"
import budget "budget"
import http "http"
import hpack "http/hpack"
import http2 "http/v2"
import owned "owned"
import rt "runtime"

// The limits h2_server_begin uses when H2_Server_Config.limits is nil, from
// Saba's h2_make_limits (core/http2.odin:19-84). Where they differ from
// http2.DEFAULT_LIMITS:
//
// - streams 100 (128): RFC 9113 section 5.1.2 recommends at least 100.
// - reserved_streams 0 (128): a server never receives PUSH_PROMISE.
// - header_block_bytes, header_list_bytes 16384 (65536): the largest head an
//   exchange carries (http.MAX_HEADER_SIZE) and the request bound Saba uses.
//   A request head past header_list_bytes or header_fields is answered 431
//   without calling the handler (RFC 9113 section 10.5.1); trailers past them
//   reset their stream with ENHANCE_YOUR_CALM.
// - events 16, pending_settings 4, pending_pings 4, continuation_frames 8
//   (128, 16, 16, 32): one connection's working set; a peer that floods
//   control frames meets backpressure sooner.
// - control_frames 64 (32): the frames queued for the wire. The queue starts
//   with 8 and grows while full, so a connection that answers many streams
//   at once writes their responses together (64 frames fill the 128 parts of
//   a write, http2.OUTPUT_GATHER_PARTS), and an idle one holds 8.
// - work_per_feed 32768 (128): one feed takes a whole 16 KiB read and its
//   frames, so the task does not yield back for every few frames.
// - unproductive_frames 200 (256): Saba's burst, refilled at 50 tokens a second.
// - The receive budget is 1 MiB per connection (receive_window_bytes and
//   retained_body_bytes): what all its requests hold unread together. A
//   stream starts with a 64 KiB window and grows to 256 KiB, a quarter of
//   the budget, while its handler reads (stream_receive_window_max_bytes).
H2_SERVER_DEFAULT_LIMITS :: H2_Limits {
	frame_payload_bytes  = 16384,
	streams              = 100,
	reserved_streams     = 0,
	header_block_bytes   = 16384,
	header_list_bytes    = 16384,
	header_fields        = 128,
	hpack_table_bytes    = 4096,
	retained_body_bytes  = 1048576,
	body_chunks          = 64,
	events               = 16,
	control_frames       = 64,
	pending_settings     = 4,
	pending_pings        = 4,
	continuation_frames  = 8,
	work_per_feed        = 32768,
	unproductive_frames  = 200,
	unproductive_refund  = 4,
	receive_window_bytes = 1048576,
}

// What an idle HTTP/2 connection's scratch starts at (H2_Driver): fields and
// name octets for a response's section, finished streams to reap, and its
// request slots (H2_Server). Each grows on demand up to its configured bound.
H2_FIELDS_INITIAL :: 16
H2_NAMES_INITIAL :: 512
// Past these the response scratch settles back after its section is sent.
H2_FIELDS_KEEP :: 64
H2_NAMES_KEEP :: 4096
H2_REAP_INITIAL :: 4
H2_REQUESTS_INITIAL :: 4

// HTTP/2 defaults: the ingress buffer of either role, the 1xx heads a client
// skips, and the timeouts of H2_Client_Config and H2_Server_Config.
H2_DEFAULT_INGRESS :: 16 * mem.Kilobyte
H2_DEFAULT_INFORMATIONAL :: 7
H2_DEFAULT_SETTINGS_TIMEOUT :: 10 * time.Second
H2_DEFAULT_IDLE_TIMEOUT :: 5 * time.Second
H2_DEFAULT_BODY_TIMEOUT :: 30 * time.Second
// The minimum-progress rule for request bodies (H2_Server_Config.body_min_rate,
// body_rate_grace): Apache's mod_reqtimeout defaults, 500 octets a second
// after 20 seconds.
H2_DEFAULT_BODY_MIN_RATE :: 500
H2_DEFAULT_BODY_RATE_GRACE :: 20 * time.Second
H2_DEFAULT_RESPONSE_TIMEOUT :: 5 * time.Second
// How long a response whose head was sent may go without a frame moving on its
// stream (H2_Server_Config.response_idle_timeout): Envoy's stream_idle_timeout.
H2_DEFAULT_RESPONSE_IDLE_TIMEOUT :: 5 * time.Minute

// Settings for one HTTP/2 server connection. Zero values select the defaults
// named.
H2_Server_Config :: struct {
	// The engine's limits, taken whole. Zero is H2_SERVER_DEFAULT_LIMITS.
	limits:                  H2_Limits,
	// The budget scope the connection charges, the parent of its own child
	// with connection_limits (docs/configs.md section 2); zero limits open no
	// child and the engine charges scope. With a managed scope, begin lowers
	// limits.streams to the stream limit that applies and scales body_chunks
	// to max(8, 2*streams) and retained_body_bytes to
	// max(64 KiB, 2*streams*frame_payload_bytes), as Saba does. Borrowed: it
	// must outlive h2_server_destroy. Zero is unmanaged.
	scope:                   Budget_Scope,
	connection_limits:       Budget_Limits,
	// With a managed scope: each request gets a child of the connection's
	// scope with these limits (H2_Request.scope). Zero opens no child: a
	// request charges the connection's scope.
	request_limits:          Budget_Limits,
	// A request body, declared or not, at most HTTP_MAX_BODY_SIZE. A declared
	// content-length above it is answered 413 without calling the handler; a
	// body that grows past it ends the request with .Capacity (413 when no
	// response head was sent, else RST_STREAM CANCEL). Zero is
	// HTTP_DEFAULT_MAX_BODY_SIZE.
	max_request_body_bytes:  i64,
	// Advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441), so a client may
	// open tunnels with :protocol (h2_tunnel_accept). Every well-formed
	// :protocol reaches the handler, not only websocket (H2_Request.protocol):
	// a handler answers one it does not support with 501 (Not Implemented).
	// A plain CONNECT (no :protocol, a TCP tunnel) is answered 501 by the
	// server itself, as on HTTP/1.1 and HTTP/3; no handler sees it.
	enable_connect_protocol: bool,
	// Never send 100 (Continue), as H1_Server_Config.no_continue. The zero
	// value sends it at the handler's first body read of a request that
	// carries expect: 100-continue, unless a response was committed or body
	// octets already came (RFC 9110 section 10.1.1).
	no_continue:             bool,
	// Bytes read from the Stream before the engine takes them. Zero is
	// H2_DEFAULT_INGRESS.
	ingress_bytes:           int,
	// Close a connection this long after it began or after its last request
	// closed, while no request is open, with GOAWAY. Nothing the client sends
	// without opening a request moves it: PING, WINDOW_UPDATE, SETTINGS,
	// PRIORITY, unknown frames and partial frames do not, so a client that
	// keeps an idle connection warm with PINGs still loses it after this long,
	// as from Go's server. A request in progress keeps the connection, PINGs
	// or not. Zero is H2_DEFAULT_IDLE_TIMEOUT.
	idle_timeout:            time.Duration,
	// Fail the connection with SETTINGS_TIMEOUT when the peer has not
	// acknowledged the server's SETTINGS after this long. Also the frame-read
	// bound: a frame (other than a DATA payload, which body_min_rate paces)
	// or a header block with its CONTINUATIONs that the client began must
	// all arrive within it, or the connection is closed (.Deadline_Exceeded), requests
	// open or not. Zero is H2_DEFAULT_SETTINGS_TIMEOUT.
	settings_timeout:        time.Duration,
	// Answer 408 to a request whose body has not moved for this long while
	// its handler has not answered (then reset it with NO_ERROR, as the body
	// is still open; the handler reads .Deadline_Exceeded). Zero is
	// H2_DEFAULT_BODY_TIMEOUT. The
	// handler's reads move it, and DATA does while the request holds nothing
	// unread before it: a request the handler leaves unread is answered this
	// long after its last read, whatever trickles into it. A client's
	// trickle into a request that is read is body_min_rate's.
	body_timeout:            time.Duration,
	// A request body must keep body_min_rate octets a second, or its stream
	// is reset with CANCEL (h2_request_read then says .Deadline_Exceeded) and its octets
	// are dropped: the time measured, less what the octets received cover at
	// the rate, must stay within body_rate_grace, and a client ahead of the
	// rate banks at most one grace of credit (a body that stops after a fast
	// start is reset within two graces). Only time the connection waited while
	// the client had room to send a full frame, on the stream and the
	// connection, is measured: while the application leaves the window full,
	// or the connection runs handlers, the client is not the slow side. Nor
	// is it on a request with expect: 100-continue before the handler's first
	// read sends the 100: a client waits for it before it sends the body. A
	// one-octet trickle that keeps
	// body_timeout from firing cannot hold a stream past the grace this way.
	// "Room" is a window of at least the smallest of a frame
	// (frame_payload_bytes), the rate and a quarter of the window's size, on
	// both: what a client can send at the rate. While the connection window
	// is full of other requests' unread octets no request is measured;
	// body_timeout then clears the requests their handlers do not read. A
	// request whose body streams by design (a client that waits for the
	// response between messages, as gRPC's bidirectional calls do) is not
	// slow: its handler turns the rule off for it with
	// h2_request_body_min_rate (request_body_min_rate in the unified server).
	// Zero is H2_DEFAULT_BODY_MIN_RATE and H2_DEFAULT_BODY_RATE_GRACE; a
	// negative body_min_rate turns the rule off.
	body_min_rate:           int,
	body_rate_grace:         time.Duration,
	// The connection's output must keep response_min_rate octets a second, or
	// the connection is closed (.Deadline_Exceeded) and its requests reset: the time the
	// connection waited while the Stream refused writes that hold a frame of a
	// request keeping the rule, less what the octets written cover at the
	// rate, must stay within response_rate_grace, with at most one grace of
	// credit. A handler that produces slowly is not measured, nor is flow
	// control's wait for the client's credit (response_idle_timeout bounds
	// both, once the head was sent).
	// The rule is the connection's, not a stream's: the Stream is what the
	// client reads slowly, whichever streams share it, so one stream is never
	// charged for another's octets; the connection, and so a response that
	// turned the rule off beside a slow normal one, is closed whole. A
	// response that streams by design (server-sent events, long polling)
	// turns the rule off for itself with h2_response_min_rate
	// (response_min_rate in the unified server); refusals of output that
	// holds only such responses' or tunnels' frames are not charged.
	// Zero is H2_DEFAULT_BODY_MIN_RATE and H2_DEFAULT_BODY_RATE_GRACE; a
	// negative response_min_rate turns the rule off.
	response_min_rate:       int,
	response_rate_grace:     time.Duration,
	// Reset a request (CANCEL, .Deadline_Exceeded) whose handler has not
	// answered (its response head ready) this long after its body ended: the
	// wait for the handler's head alone. Once it answered, a head the server
	// has yet to send (its output serves the streams in turn, behind the send
	// pool) is bounded by response_idle_timeout, as the rest of the response
	// is. Also bounds the GOAWAY flush and a stalled write of the connection
	// (counted on its ticks, as the rate rules). Zero is
	// H2_DEFAULT_RESPONSE_TIMEOUT. A handler that needs longer to answer (a
	// long poll, work on another thread) sets its own deadline with
	// h2_response_deadline (response_deadline in the unified server).
	response_timeout:        time.Duration,
	// Reset a request (CANCEL, .Deadline_Exceeded) whose response head was
	// sent once nothing has moved on its stream for this long: every frame
	// the response queues or the Stream takes, every octet of its body flow
	// control lets out, and every DATA the request receives, restarts it,
	// so a response that streams by design (server-sent events, a long poll
	// that answered its head) may stay silent up to this long between
	// frames, and a client that grants no flow-control credit holds the
	// stream at most this long. A WINDOW_UPDATE moves nothing by itself: a
	// client that keeps the window below the smallest DATA frame
	// (H2_Limits.data_frame_min_bytes, 1 KiB) gets no octet and is reset
	// the same way. h2_response_deadline replaces it for one request. Zero
	// is H2_DEFAULT_RESPONSE_IDLE_TIMEOUT (5 minutes, as Envoy's
	// stream_idle_timeout); negative is .Invalid_Config.
	response_idle_timeout:   time.Duration,
	// How long the connection takes new requests from h2_server_begin, as
	// Envoy's max_connection_duration: past it the connection drains as
	// h2_server_shutdown(s, {}) does (no new request, the open ones finish
	// under their own timeouts, then the close), with one GOAWAY and no PING
	// barrier since a quiet client may not answer one, and a later
	// h2_server_shutdown's deadline still applies. Zero is off; negative is
	// .Invalid_Config.
	max_connection_duration: time.Duration,
	// Allocates the engine, the buffers and every request's storage. It must
	// be usable from any worker. Zero is context.allocator at h2_server_begin.
	allocator:               mem.Allocator,
}

// One HTTP/2 server connection. Never copy or move it after h2_server_begin.
H2_Server :: struct {
	_driver:      H2_Driver,
	_self:        ^H2_Server,
	_config:      H2_Server_Config,
	_handler:     H2_Handler,
	_user:        rawptr,
	_requests:    []^H2_Server_Stream,
	// _requests grows on demand up to this: two slots per stream allowed.
	_requests_max: int,
	// One past the last slot of _requests in use: the walks over the
	// requests stop there (h2_server_slots). A request takes the first free
	// slot, so the slots in use stay at the front.
	_high:        int,
	// Every slot below it is in use: the search for the first free slot
	// starts here, not at the front (h2_server_open).
	_slot_from:   int,
	// Requests whose body rate account began (rate_begun), which
	// h2_server_rate_accounts ticks.
	_rated:       int,
	// Freed request records kept for the next requests (h2_server_stream_new):
	// a connection that serves one request after another allocates none.
	_spare:       [H2_SPARE_STREAMS]^H2_Server_Stream,
	_spares:      int,
	// The streams h2_server_mark queued for the handlers, first to last, and
	// the handler passes so far.
	_dirty_head:  ^H2_Server_Stream,
	_dirty_tail:  ^H2_Server_Stream,
	_passes:      u64,
	// A handler's call is under way (h2_server_run_handlers).
	_handling:    bool,
	// Requests with a Deferred (h2_request_defer), which each handler pass
	// polls.
	_deferred:    int,
	// The output schedule: the output pass visits the requests on the ready
	// list, in its order, and no other. A request joins it when it may have
	// output to frame or a deadline to judge (its handler was marked or ran,
	// the engine moved its output (h2_server_schedule), its entry in the
	// deadline heap came due) and leaves it when a visit finds nothing to do.
	// A stream that needs a send pool chunk and finds none leaves it for the
	// pool waiters below.
	_ready_head:    ^H2_Server_Stream,
	_ready_tail:    ^H2_Server_Stream,
	_ready_count:   int,
	// The pool waiters: requests whose next DATA frame, and tunnels whose
	// next write, needs a send pool chunk the pool had none of, first
	// refused first (h2_server_pool_park), in one queue. Each output pass
	// wakes as many as the pool has chunks free, in this order: a request to
	// the ready list, a tunnel to its turn in the pass's tunnel step. While
	// any waits or is woken, a request or tunnel not woken queues behind them
	// instead of taking a chunk, so the chunks a written frame gives back go
	// to whoever waited longest, and with more streams sending than
	// body_chunks no request waits out response_idle_timeout without a first
	// DATA frame, nor does a tunnel wait forever behind response demand. A
	// waiter is off the ready list; its deadlines stay in the heap. A request
	// held back only by the pool's lookahead is no waiter: its own queued
	// frame's write brings it back.
	_pool_head:     ^H2_Server_Stream,
	_pool_tail:     ^H2_Server_Stream,
	_pool_count:    int,
	// The tickets given to waiters as they first park, in that order.
	_pool_tickets:  u64,
	// Waiters woken for a free chunk that have not had their turn yet:
	// requests on the ready list, and tunnels (on _pool_tunnels) whose turn
	// is this pass's tunnel step. While any waits or is woken, a request or
	// tunnel not woken takes no chunk (h2_server_pool_barrier).
	_pool_woken:    int,
	_pool_tunnels:  ^H2_Server_Stream,
	// The credit waiters for the connection's window: requests whose next
	// DATA frame has no room in the connection's send window, in the order
	// they began to wait (h2_server_credit_park). A request whose send window
	// is short of a frame takes no send pool chunk: the engine would hold the
	// chunk until credit came, and a client that grants none would pin the
	// pool for response_idle_timeout while every other stream waits for a
	// chunk. The connection's credit belongs to no stream, so each output
	// pass reads the connection's window once while any waits here, and wakes
	// them all to the ready list once it reaches what one of them waits for
	// (h2_server_credit_wake). A
	// request that waits for its own stream's window is on no list: the
	// engine's watch reports each credit to it (h2_server_output_watch).
	_credit_head:   ^H2_Server_Stream,
	_credit_tail:   ^H2_Server_Stream,
	_credit_count:  int,
	// No more than the smallest window a waiter here waits for
	// (H2_Server_Stream.credit_least): the pass wakes them once the
	// connection's window reaches it, which only a WINDOW_UPDATE for the
	// connection does, so a window that stays short wakes nobody again.
	_credit_least:  i64,
	// The deadline heap and the slot index below, reserved together at
	// h2_server_begin from the stream limit (h2_server_reserve): nothing of
	// the schedule is allocated after it.
	_schedule:      []^H2_Server_Stream,
	// The deadline heap: the requests off the ready list that have a
	// deadline or a body rate tick ahead (H2_Server_Stream.due), the earliest
	// first. It holds a slot for each request the connection may hold
	// (_requests_max), so a push never needs more.
	_due:           []^H2_Server_Stream,
	_due_count:     int,
	// The clock the last output pass took the heap's due entries on.
	_due_clock:     Deadline,
	// The request on each of the engine's stream slots (Stream_Handle.slot),
	// for the engine's output watch (h2_server_output_watch).
	_by_slot:       []^H2_Server_Stream,
	// Visits of the output pass (h2_server_visit), for the tests.
	_visits:        u64,
	// h2_server_shutdown, from any thread: the call that claims _stopping
	// stores the deadline, then raises the flag.
	_stopping:       bool,
	_shutdown_at:    i64,
	_shutdown_epoch: u64,
	_shutdown:       bool,
	// The task has seen the shutdown, or max_connection_duration ended, and
	// set the drain deadline; _stop_seen: it has seen h2_server_shutdown's.
	_draining:    bool,
	_stop_seen:   bool,
	_drain:       Deadline,
	// When max_connection_duration ends; zero when off.
	_aged_at:     Deadline,
	_stats:       H2_Server_Stats,
	// Last, so the release zeroes the record before it and leaves the gate
	// closed for a call still on its way in (any_thread_zero).
	_gate:        Any_Thread_Gate,
}

// A request stream of one H2_Server. It wraps the engine's generation-checked
// stream handle, never the wire stream id, so a stale id cannot reach a later
// stream.
H2_Stream_Id :: struct {
	_handle: http2.Stream_Handle,
	// The request's slot in the server (H2_Server._requests), which it keeps
	// until it is released: the engine may reap a closed request's stream
	// and give its slot to a later stream while the handler still holds the
	// request, so the request is not looked up by its engine slot.
	_slot:   int,
}

// One request as the handler sees it. Strings and headers belong to the
// server and stay valid until the handler returns .Done.
H2_Request :: struct {
	id:             H2_Stream_Id,
	// Pseudo-headers. protocol is the :protocol of an extended CONNECT
	// (RFC 8441), "" otherwise: any token the client sent, websocket or
	// another (connect-udp, connect-ip). A handler that does not support it
	// answers 501 (Not Implemented, RFC 9110 section 15.6.2) with h2_respond
	// rather than h2_tunnel_accept. A handler that answers with an exchange
	// initialises it with .HEAD when method is "HEAD" and .GET otherwise.
	// authority is :authority, or the Host field's value when the request
	// named its authority with Host alone (RFC 9113 section 8.3.1).
	method:         string,
	scheme:         string,
	authority:      string,
	path:           string,
	protocol:       string,
	// The regular header fields, lowercase as HTTP/2 sends them. Cookie
	// fields a client split arrive as one, joined with "; " (RFC 9113 section 8.2.3).
	headers:        []http.Header,
	// The request's trailer fields, once they arrived; nil before.
	trailers:       []http.Header,
	// From content-length, or -1 when the request carried none.
	content_length: i64,
	// The request's budget scope: a child with H2_Server_Config.request_limits,
	// or the connection scope. Zero when the connection is unbudgeted.
	scope:          Budget_Scope,
	// Allocates per-request memory charged to scope (the configured allocator
	// when unbudgeted). The handler frees what it allocates.
	allocator:      mem.Allocator,
	// Free for the handler: its per-request state.
	user:           rawptr,
	// The stream ended: its response completed, or it was reset (reset is
	// then true). Nothing the handler does reaches the peer any more; the
	// server stops using the exchange it was given. The handler releases what
	// it holds and returns .Done.
	closed:         bool,
	reset:          bool,
}

// Runs for a new request and again on every change of it: body bytes or its
// end, trailers, exchange room after the server sent a chunk, tunnel
// readiness when no step is attached, and close. It answers with h2_respond
// (now or on a later call) or h2_tunnel_accept.
//
// Return .Waiting until something changes, .Yield to run again in this
// resume, and .Done only once request.closed: an earlier .Done abandons the
// request, which resets the stream with CANCEL.
H2_Handler :: #type proc(server: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result

// Counters of one connection; h2_server_stats reads them from any thread.
H2_Server_Stats :: struct {
	// h2_server_resume calls.
	resumes:       u64,
	// Passes of the resume loop over the connection's steps (read, feed,
	// events, handlers, flush, write), up to a few per resume while they make
	// progress. A connection that waits takes none.
	passes:        u64,
	// Requests whose handler has not returned .Done.
	streams_open:  u64,
	// Requests the server accepted.
	streams_total: u64,
	// Octets the connection's Stream took: frames, before TLS adds its records.
	bytes_sent:    u64,
	// Writes the Stream took them in: system calls over TCP, records over TLS.
	writes:        u64,
}

// An RFC 8441 tunnel: the DATA frames of one extended CONNECT stream as a
// byte stream. A small handle: copies are aliases, and every call checks it
// still names a live tunnel.
H2_Tunnel :: struct {
	_driver: ^H2_Driver,
	_state:  ^H2_Tunnel_State,
	_handle: http2.Stream_Handle,
}

// Steps a session over a tunnel (a websocket, say) on the connection task,
// whenever the tunnel's readiness changes and when it closes. It may call
// h2_tunnel_read, _write, _finish and _reset. .Done detaches it; .Yield runs
// it again in this resume.
H2_Tunnel_Step :: #type proc(t: ^H2_Tunnel, user: rawptr) -> Resume_Result

// Starts serving HTTP/2 on stream: queues the server preface and SETTINGS.
// task runs this call and owns stream, which is open (TCP, or TLS after the
// handshake). handler runs on task for every request; user is passed to it.
// On error nothing was kept and the Stream is still the caller's to use.
h2_server_begin :: proc(
	s: ^H2_Server,
	task: ^Task,
	stream: ^Stream,
	config: H2_Server_Config,
	handler: H2_Handler,
	user: rawptr,
) -> Error {
	if s == nil || task == nil || task.runtime == nil || stream == nil || handler == nil {
		return General_Error.Invalid_Config
	}

	if s._self != nil {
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

	if stream._phase != .Open {
		return stream_phase_error(stream)
	}

	settings, limits, valid := h2_server_config_resolve(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	s^ = {}
	slots := max(2, 2 * limits.streams)
	requests, allocation := make(
		[]^H2_Server_Stream,
		min(H2_REQUESTS_INITIAL, slots),
		settings.allocator,
	)

	if allocation != nil {
		return allocation
	}

	options := http2.Engine_Options {
		max_stream_capacity     = slots,
		control_frame_bytes     = 256,
		header_sections         = 4,
		enable_push             = false,
		promise_policy          = .Decline,
		enable_connect_protocol = settings.enable_connect_protocol,
	}

	driver := H2_Driver_Config {
		role             = .Server,
		limits           = limits,
		options          = options,
		scope            = settings.scope,
		scope_limits     = settings.connection_limits,
		ingress_bytes    = settings.ingress_bytes,
		idle_timeout     = settings.idle_timeout,
		settings_timeout = settings.settings_timeout,
		close_timeout    = settings.response_timeout,
		output_rate      = settings.response_min_rate,
		output_grace     = settings.response_rate_grace,
		tunnels          = slots,
		allocator        = settings.allocator,
	}

	hooks := H2_Driver_Hooks {
		owner   = s,
		event   = h2_server_event,
		tunnel  = h2_server_tunnel_changed,
		streams = h2_server_has_streams,
		rated   = h2_server_rated,
		busy    = h2_server_busy,
		pool_admit = h2_server_pool_admit,
		pool_took = h2_server_pool_took,
	}

	if error := h2_driver_init(&s._driver, task, stream, driver, hooks); error != nil {
		delete(requests, settings.allocator)
		s^ = {}
		return error
	}

	if reserved := h2_server_reserve(s, slots, settings.allocator); reserved != nil {
		delete(requests, settings.allocator)
		h2_driver_destroy(&s._driver)
		s^ = {}
		return reserved
	}

	s._self = s
	s._config = settings
	s._handler = handler
	s._user = user
	s._requests = requests
	s._requests_max = slots
	if settings.max_connection_duration > 0 {
		s._aged_at = deadline_after(task.runtime, settings.max_connection_duration)
	}

	h2_server_schedule(s)
	return {}
}

// Reserves the output schedule for slots requests: the deadline heap and the
// index of the engine's stream slots, one block, so no request's open or
// visit allocates for it. The engine's stream slots are fewer than slots
// (its max_stream_capacity).
h2_server_reserve :: proc(
	s: ^H2_Server,
	slots: int,
	allocator: mem.Allocator,
) -> mem.Allocator_Error {
	assert(slots > 0 && s._schedule == nil)
	schedule, allocation := make([]^H2_Server_Stream, 2 * slots, allocator)

	if allocation != nil {
		return allocation
	}

	s._schedule = schedule
	s._due, s._by_slot = schedule[:slots], schedule[slots:]
	return nil
}

// Asks the server's ready engine to tell it of every stream whose output it
// moved (h2_server_output_watch), which puts the stream's request on the
// ready list. h2_server_begin calls it; without it a request whose frames
// wait for a write is never visited again.
h2_server_schedule :: proc(s: ^H2_Server) {
	assert(s._driver.engine_ready)
	watched := http2.connection_output_watch(&s._driver.engine, h2_server_output_watch, s)
	assert(watched == nil)
}

// One resume of the connection task: drives the Stream, reads and feeds the
// engine, dispatches its events, runs handlers and response producers, steps
// attached tunnels, flushes and writes until the Stream would block, then
// arms the read and write waits and the earliest deadline. Return its result
// from the task's resume.
//
// .Done comes only after the Stream is closed and quiescent and every
// handler returned .Done; then call h2_server_destroy (from on_done).
h2_server_resume :: proc(s: ^H2_Server) -> Resume_Result {
	if !h2_server_valid(s) {
		return .Done
	}

	if !owner_resume(s._driver.task, "h2_server_resume") {
		return .Done
	}

	d := &s._driver
	intrinsics.atomic_add_explicit(&s._stats.resumes, 1, .Relaxed)

	if error := stream_drive(d.stream); error != nil && !d.closing {
		h2_driver_lost(d, error)
	}

	d.passing = true
	defer d.passing, d.clock = false, {}

	// A resume steps on while the Stream makes progress (a record read or
	// written, readiness recorded): the next step reads, answers and writes
	// in this resume instead of yielding the task to look at its socket
	// again. A step ends on a wait without progress (the socket's interest
	// armed: the reactor wakes the task), on work it leaves (a yield), or at
	// H2_STEPS. Each step's passes judge the deadlines, the shutdown's
	// among them.
	for _ in 0 ..< H2_STEPS {
		result, more, finished := h2_server_step(s)

		if finished {
			return result
		}

		if !more {
			h2_server_publish_stats(s)
			return result
		}
	}

	h2_server_publish_stats(s)
	return .Yield
}

// One step of h2_server_resume: passes while they make progress, then the
// wait. more: the wait found progress the next step can use now. finished:
// result ends the connection's resume as it is (the close is done).
h2_server_step :: proc(s: ^H2_Server) -> (result: Resume_Result, more: bool, finished: bool) {
	d := &s._driver
	d.yield, d.fed_yield = false, false
	// Passes run while they make progress; a budget spent with progress left
	// yields, so other tasks run in between.
	progressed := false

	engine_only := false

	for pass in 0 ..< H2_PASSES {
		d.clock = {}
		d.fed_yield, d.engine_more = false, false
		progressed = h2_server_pass(s, pass == H2_PASSES - 1)
		progressed = h2_driver_more(d, progressed, &engine_only)
		intrinsics.atomic_add_explicit(&s._stats.passes, 1, .Relaxed)
		if d.closing {
			if closed, done := h2_server_close_step(s); done {
				return closed, false, true
			}

			progressed = false
			break
		}

		if !progressed || d.yield {
			break
		}
	}

	if progressed || d.yield {
		return .Yield, false, false
	}

	if d.closing {
		return h2_driver_wait_closing(d, h2_server_next_deadline(s)), false, false
	}

	result, more = h2_driver_wait_step(d, h2_server_next_deadline(s))
	return result, more, false
}

// The task's on_cancel: aborts the Stream and the engine, closes every request
// (reset), runs each handler that still holds one once more with
// request.closed (what it returns is ignored: h2_server_destroy frees the
// requests still held) and drives the Stream until it is quiescent. Return its
// result from on_cancel.
h2_server_cancel :: proc(s: ^H2_Server) -> Resume_Result {
	if !h2_server_valid(s) {
		return .Done
	}

	if !owner_resume(s._driver.task, "h2_server_cancel") {
		return .Done
	}

	d := &s._driver
	_ = stream_drive(d.stream)

	if !d.aborted {
		d.aborted, d.closing = true, true
		d.peer_gone = true
		h2_driver_record(d, .Host_Cancelled)
		stream_abort(d.stream)
		if d.engine_ready {
			_ = http2.connection_abort(&d.engine, http2.HTTP2_Error.Closed)
		}
	}

	h2_server_close_all(s)
	_ = h2_server_run_handlers(s)
	h2_server_publish_stats(s)

	return stream_teardown(d.stream)
}

// Releases everything the server holds: requests (without calling the
// handler again), tunnels, the engine, buffers and the wake signal. Call it
// from the task's on_done, before stream_destroy. The server is zero after it.
h2_server_destroy :: proc(s: ^H2_Server) {
	if s == nil || s._self != s {
		return
	}

	if !owner_or_idle(s._driver.task, "h2_server_destroy") {
		return
	}

	any_thread_close(&s._gate)
	d := &s._driver

	if d.engine_ready {
		// The engine drops what it holds of the requests freed below.
		_ = http2.connection_output_watch(&d.engine, nil, nil)
	}

	for &st in s._requests {
		if st != nil {
			h2_server_free_stream(s, st)
			st = nil
		}
	}

	s._dirty_head, s._dirty_tail = nil, nil
	s._ready_head, s._ready_tail, s._ready_count = nil, nil, 0
	s._due_count = 0
	h2_server_free_spares(s)
	allocator := s._config.allocator
	h2_driver_destroy(d)
	delete(s._requests, allocator)
	delete(s._schedule, allocator)
	any_thread_zero(s, offset_of(H2_Server, _gate))
}

// Starts a graceful shutdown from any thread: the server sends GOAWAY
// (NO_ERROR) with 2^31-1 and a PING, then, one round trip later (the PING's
// answer), GOAWAY with the highest request it processed (RFC 9113 section
// 6.8), takes no new request after that, lets open ones finish until
// deadline, resets those still open then and closes the connection once
// none is left. Zero: no deadline, as h1_server_shutdown's; each request's own
// timeouts (response_timeout, response_idle_timeout, h2_response_deadline)
// bound it.
// A stream the client opens after the final GOAWAY is ignored, so a request
// racing it comes back not processed and may be retried. A websocket
// session over one of its tunnels is closed with 1001 at once. The first
// call's deadline stands.
// A client that never answers the PING holds the final GOAWAY back, not the
// close: once no stream is left, close_timeout (response_timeout, 5 s by
// default) bounds the wait, after which the connection is aborted (the
// socket reset, the first GOAWAY possibly unread) and h2_server_failure
// reports .Deadline_Exceeded, as Go's server closes after its GOAWAY timer.
// Kept on purpose (adversarial review 2026-12): a client that answers no
// PING in that time is not reading, and a graceful close cannot wait on it.
h2_server_shutdown :: proc(s: ^H2_Server, deadline: Deadline) {
	if s == nil || !any_thread_enter(&s._gate) {
		return
	}

	defer any_thread_leave(&s._gate)
	if s._self != s {
		return
	}

	if _, claimed := intrinsics.atomic_compare_exchange_strong(&s._stopping, false, true); claimed {
		intrinsics.atomic_store_explicit(&s._shutdown_at, deadline.at, .Relaxed)
		intrinsics.atomic_store_explicit(&s._shutdown_epoch, deadline.epoch, .Relaxed)
		intrinsics.atomic_store_explicit(&s._shutdown, true, .Release)
	}

	_ = signal_wake(s._driver.signal)
}

// The connection's counters. Safe from any thread: h2_server_destroy waits
// for a read in progress before it zeroes them. Zero after h2_server_destroy.
h2_server_stats :: proc(s: ^H2_Server) -> H2_Server_Stats {
	if s == nil || !any_thread_enter(&s._gate) {
		return {}
	}

	defer any_thread_leave(&s._gate)
	if s._self != s {
		return {}
	}

	return {
		resumes = intrinsics.atomic_load_explicit(&s._stats.resumes, .Relaxed),
		passes = intrinsics.atomic_load_explicit(&s._stats.passes, .Relaxed),
		streams_open = intrinsics.atomic_load_explicit(&s._stats.streams_open, .Relaxed),
		streams_total = intrinsics.atomic_load_explicit(&s._stats.streams_total, .Relaxed),
		bytes_sent = intrinsics.atomic_load_explicit(&s._driver.bytes_sent, .Relaxed),
		writes = intrinsics.atomic_load_explicit(&s._driver.writes, .Relaxed),
	}
}

// Why the connection ended (docs/errors.md, section 2), its most specific
// cause: a budget's refusal, the engine's error (an H2_Error_Code for the
// peer's violation), else its Error (the Stream's, a timeout, the peer's
// close, a cancel). While it runs, the budget's refusal of a request's
// allocation (a trailer copy) that the connection survived, else nil. Valid
// until h2_server_destroy. On the server's task, or on no task (on_done). The
// peer's GOAWAY code is h2_server_peer_code.
h2_server_failure :: proc(s: ^H2_Server) -> Error {
	if !h2_server_valid(s) {
		return nil
	}

	if !owner_or_idle(s._driver.task, "h2_server_failure") {
		return nil
	}

	d := &s._driver
	failure := H2_Failure_Detail {
		error     = d.error,
		engine    = d.engine_error,
		peer_code = d.goaway_code,
		budget    = d.budget_failure,
	}

	if d.transport_failed {
		failure.http = .IO_Failed
	}

	if failure.error == nil && failure.budget != .None {
		return failure.budget
	}

	return h2_failure_cause(failure)
}

// The code of the peer's GOAWAY (an H2_Error_Code), zero before it sent one.
// Valid until h2_server_destroy; on the server's task, or on no task.
h2_server_peer_code :: proc(s: ^H2_Server) -> u32 {
	if !h2_server_valid(s) || !owner_or_idle(s._driver.task, "h2_server_peer_code") {
		return 0
	}

	return s._driver.goaway_code
}

// Why the tunnel closed: .Peer_Reset for the peer's RST_STREAM (its code is
// h2_tunnel_peer_code), .Handle_Closed when it was reset or closed here. nil while it
// is open, and once released (the stream freed, or its exchange destroyed).
h2_tunnel_failure :: proc(t: ^H2_Tunnel) -> Error {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_failure") {
		return nil
	}

	state, error := h2_tunnel_get(t)

	if error != nil || !state.closed {
		return nil
	}

	if state.remote_reset {
		return .Peer_Reset
	}

	if state.reset_sent {
		return .Handle_Closed
	}

	return nil
}

// The HTTP/2 error code of the peer's RST_STREAM (an H2_Error_Code) once it
// reset the tunnel, zero otherwise.
h2_tunnel_peer_code :: proc(t: ^H2_Tunnel) -> u32 {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_peer_code") {
		return 0
	}

	state, error := h2_tunnel_get(t)

	if error != nil || !state.closed || !state.remote_reset {
		return 0
	}

	return state.reset_code
}

// Reads request body bytes into buffer and returns their count, handing the
// peer flow-control credit for exactly those bytes. The first read of a
// request that carries expect: 100-continue sends a 100 (Continue) head
// first, unless a response was committed or body octets already came (RFC
// 9110 section 10.1.1), as h1_request_read does. .Pending: no byte has
// arrived yet (the handler runs again when one does). .EOF: the body
// ended. Once the request closed, why: .Peer_Reset for the peer's
// RST_STREAM, .Deadline_Exceeded for a deadline, the connection's Error when it ended,
// .Handle_Closed otherwise. A request accepted as a tunnel is .Wrong_Phase.
h2_request_read :: proc(s: ^H2_Server, id: H2_Stream_Id, buffer: []u8) -> (int, Error) {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return 0, error
	}

	if st.request.closed {
		return 0, h2_server_closed(st)
	}

	if st.tunnel != nil {
		return 0, .Wrong_Phase
	}

	if st.oversized {
		return 0, st.reason
	}

	if st.expects_continue && len(buffer) > 0 {
		if refused := h2_server_continue(s, st); refused != nil {
			return 0, refused
		}
	}

	n := h2_input_read(&s._driver, &st.input, buffer)

	if n > 0 {
		// Reading moves the body (body_timeout).
		st.deadline = h2_server_stream_deadline(s, st)
		return n, {}
	}

	if len(buffer) == 0 && h2_input_bytes(&s._driver, &st.input) > 0 {
		return 0, {}
	}

	if st.input.end && h2_input_bytes(&s._driver, &st.input) == 0 {
		return 0, .EOF
	}

	return 0, .Pending
}

// Sets the minimum average rate this request's body must keep, in octets a
// second (H2_Server_Config.body_min_rate, measured from the request's start
// with the server's grace): a negative rate turns the rule off for this
// request, zero restores the server's. For a body that streams by design,
// such as a bidirectional call whose client waits for the response between
// messages. On the connection task.
h2_request_body_min_rate :: proc(s: ^H2_Server, id: H2_Stream_Id, rate: int) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	st.rate_override = rate
	// Another stream's handler may turn the rule on: a measured body is
	// ticked on every pass.
	h2_server_ready(st)
	return {}
}

// Turns the connection's output rule (H2_Server_Config.response_min_rate)
// off for this request's response with a negative rate, for one that streams
// by design to a client that may read slowly (server-sent events, long
// polling); zero, or any positive rate, keeps it on, at the connection's
// rate: the rule measures the connection, which is not measured while every
// open request turned it off or is a tunnel. Such a response may go silent
// for response_idle_timeout between frames; h2_response_deadline sets a
// deadline of its own, or none.
h2_response_min_rate :: proc(s: ^H2_Server, id: H2_Stream_Id, rate: int) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	st.response_rate = rate
	return {}
}

// Sets the deadline by which this request's response must be done, in place
// of H2_Server_Config.response_timeout (the wait for the head) and
// response_idle_timeout (the silence allowed once the head was sent), as Go's
// http.ResponseController.SetWriteDeadline: at deadline the stream is reset
// with CANCEL and the request closes with .Deadline_Exceeded, whatever the
// response sent until then. Zero: no deadline, for a response that streams
// for as long as the client stays (server-sent events) or a long poll. A
// later call replaces the deadline; nothing the stream does moves it. While
// the request body is still open and unanswered, body_timeout still bounds
// it. On the connection task. A request accepted as a tunnel is .Wrong_Phase
// (h2_tunnel_wake_at steps a tunnel by a deadline).
h2_response_deadline :: proc(s: ^H2_Server, id: H2_Stream_Id, deadline: Deadline) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	if st.tunnel != nil {
		return .Wrong_Phase
	}

	st.deadline_set, st.deadline_fixed = true, deadline
	st.deadline = h2_server_stream_deadline(s, st)
	// An earlier deadline than the one the heap holds for it.
	h2_server_ready(st)
	return {}
}

// A producer for work on another thread that answers this request: the
// request's one Deferred, begun on the connection task at the first call.
// Hand the producer to the worker; its deferred_producer_complete wakes the connection,
// whose resume loop sees the completion (deferred_poll) and calls the handler
// again, which then answers on the connection task. Each call returns a new
// producer; release each with deferred_producer_release. The Deferred ends
// when the request is released: a later completion wakes nothing.
h2_request_defer :: proc(s: ^H2_Server, id: H2_Stream_Id) -> (Deferred_Producer, Error) {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return {}, error
	}

	if st.request.closed {
		return {}, h2_server_closed(st)
	}

	if !st.deferred_begun {
		if begun := deferred_begin(&st.deferred, s._driver.runtime, s._driver.task); begun != nil {
			return {}, begun
		}

		st.deferred_begun = true
		s._deferred += 1
	}

	return deferred_producer(&st.deferred)
}

// Answers the request with x, whose head is committed (exchange_respond) and
// whose body the handler goes on submitting. The server sends the head
// (names lowercased, the fields HTTP/2 forbids and content-length dropped,
// content-length written from the head), then each body chunk, releasing it
// and calling the handler for more, then the trailers (h2_respond_trailers)
// or END_STREAM once x is Finishing, and completes x. END_STREAM rides on the
// DATA frame of the body's last octet when x was Finishing before that frame
// went, else on an empty DATA frame.
//
// x stays the caller's: keep it alive until request.closed, then destroy it.
// A handler that abandons the request (.Done before request.closed) may
// destroy it first, and must not produce into it after: the server forgets
// it then, without touching it.
// A response that ends before the request body did resets the stream with
// NO_ERROR after it drains (RFC 9113 section 8.1). A cancelled or failed x
// resets the stream. A second answer, or an x not producing, is .Wrong_Phase.
// A head with more fields than the connection's limits.header_fields, or a
// field section larger than its limits.header_list_bytes (each name and value
// and 32 octets a field, RFC 9113 section 6.5.2), counting the :status,
// content-length and date the server adds, is .Capacity and nothing is sent.
h2_respond :: proc(s: ^H2_Server, id: H2_Stream_Id, x: ^Exchange_Body) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	if x == nil {
		return General_Error.Invalid_Config
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	if st.oversized {
		return st.reason
	}

	if st.exchange != nil || st.tunnel != nil || st.final_sent {
		return .Wrong_Phase
	}

	if x.state != .Producing && x.state != .Finishing {
		return .Wrong_Phase
	}

	if head, have := exchange_head(x); have {
		if checked := h2_response_head_check(&s._driver, head, st.request.method); checked != nil {
			return checked
		}
	}

	h2_server_answer(s, st, x)

	return {}
}

// Makes x the request's response: its deadline moves to the answer's, the
// exchange tells the request of every move its producer makes, wherever the
// producer runs (h2_server_exchange_moved), and the output pass visits it.
// Within a handler's call the deadline waits for that visit, which comes
// after the handlers and reads the clock once for every request they
// answered, as h2o's loop reads it once for every request it serves: the
// deadline counts from a time no earlier than the answer, so it is judged
// late by at most the handlers' time, never early.
h2_server_answer :: proc(s: ^H2_Server, st: ^H2_Server_Stream, x: ^Exchange_Body) {
	assert(st.exchange == nil && x != nil)
	st.exchange = x
	st.offset, st.sent = 0, 0

	if s._handling {
		st.deadline_pending = true
	} else {
		st.deadline = h2_server_stream_deadline(s, st)
	}

	exchange_notify_set(x, h2_server_exchange_moved, st)
	h2_server_ready(st)
}

// The server stops using the request's exchange: it no longer hears its
// moves. The handler keeps it, and destroys it.
h2_server_unanswer :: proc(st: ^H2_Server_Stream) {
	if x := st.exchange; x != nil {
		exchange_notify_set(x, nil, nil)
		st.exchange = nil
	}
}

// The producer of the request's exchange gave it something to send
// (exchange_notify_set): the request joins the ready list.
h2_server_exchange_moved :: proc(user: rawptr) {
	st := cast(^H2_Server_Stream)user
	assert(st.exchange != nil)
	h2_server_ready(st)
}

// Builds head's field section in d's buffers as h2_server_output will, and
// measures it as the engine will before it sends it: .Capacity when the
// buffers cannot hold it, or it has more fields than d.limits.header_fields
// or a size past d.limits.header_list_bytes. Nothing is kept: the output
// path builds the section again.
h2_response_head_check :: proc(d: ^H2_Driver, head: http.Response_Head, method: string) -> Error {
	fields, fits := h2_driver_response_fields(
		d,
		head.status,
		head.headers,
		head.content_length,
		true,
		method,
		H2_DATE_SHAPE,
	)

	if !fits {
		return .Capacity
	}

	limits := http2.Header_Options {
		max_fields     = d.limits.header_fields,
		max_list_bytes = d.limits.header_list_bytes,
	}

	_, measured := http2.headers_preflight(fields, .Response, limits)

	if measured == http2.HTTP2_Error.Header_Section_Oversized {
		return .Capacity
	}

	if measured != nil {
		return h2_engine_error(measured)
	}

	return {}
}

// Sets the response trailers, sent as a final HEADERS with END_STREAM and
// filtered like the head. Call it before the exchange reaches Finishing; a
// later call replaces earlier trailers until the server sends them. The
// fields are copied. A field that may not be a trailer
// (http.trailer_field_forbidden: framing, routing, authentication, cookies,
// set-cookie among them; RFC 9110 section 6.5.1) is .Reserved_Header, and
// nothing is kept.
h2_respond_trailers :: proc(s: ^H2_Server, id: H2_Stream_Id, trailers: []http.Header) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	for field in trailers {
		if http.trailer_field_forbidden(field.name) {
			return http.HTTP_Error.Reserved_Header
		}
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	if st.final_sent || st.tunnel != nil {
		return .Wrong_Phase
	}

	// The request's allocator charges its budget: a refusal is .Capacity, not
	// out of memory (docs/errors.md, row 8).
	rejected := budget_rejections(st.request.allocator)
	copied, storage, ok := h2_headers_clone(trailers, st.request.allocator)

	if !ok {
		refused, refusal := allocation_failure_budget(
			st.request.allocator,
			.Out_Of_Memory,
			rejected,
		)

		if refusal != .None {
			s._driver.budget_failure = refusal
		}

		return refused
	}

	h2_headers_free(&st.response_trailers, &st.response_trailer_storage, st.request.allocator)
	st.response_trailers, st.response_trailer_storage = copied, storage
	h2_server_ready(st)

	return {}
}

// Accepts an extended CONNECT request (RFC 8441) as a tunnel: sends a 2xx
// head with headers (filtered like a response head) and fills out. The
// request's body, from then on, is the tunnel's input. A request that is not
// an extended CONNECT, or one already answered, is .Wrong_Phase; a status
// outside 200-299 .Invalid_Config (answer those with h2_respond). .Pending:
// the engine cannot take the head right now; the handler runs again shortly.
h2_tunnel_accept :: proc(
	s: ^H2_Server,
	id: H2_Stream_Id,
	status: int,
	headers: []http.Header,
	out: ^H2_Tunnel,
) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	if out == nil || status < 200 || status > 299 {
		return General_Error.Invalid_Config
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	if st.request.protocol == "" || st.exchange != nil || st.tunnel != nil || st.final_sent {
		return .Wrong_Phase
	}

	d := &s._driver
	defer h2_driver_response_fields_settle(d)
	fields, ok := h2_driver_response_fields(
		d,
		status,
		headers,
		-1,
		false,
		date = h2_driver_date(d),
	)

	if !ok {
		// More headers than the field scratch holds.
		return .Capacity
	}

	sent := http2.connection_send_headers(&d.engine, st.handle, fields, false)

	if sent == http2.HTTP2_Error.Limit_Exceeded {
		h2_server_mark(st)
		return .Pending
	}

	if sent != nil {
		return h2_engine_error(sent)
	}

	state, created := h2_tunnel_create(d, st.handle, st)

	if !created {
		_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
		h2_server_close(s, st, true)
		return mem.Allocator_Error.Out_Of_Memory
	}

	// The request body so far is the tunnel's first input.
	state.input = st.input
	st.input = {}
	st.tunnel = state
	// A tunnel has neither deadline nor body rate (h2_tunnel_wake_at steps
	// one by a deadline): a tick an earlier output pass set would otherwise
	// wake the connection for nothing, again and again once it passed, and
	// its account would be ticked on every handler pass for nothing.
	st.deadline, st.rate_check = {}, {}
	h2_server_due_remove(s, st)
	if st.rate_begun {
		st.rate_begun = false
		s._rated -= 1
		assert(s._rated >= 0)
	}

	out^ = state.view

	return {}
}

// Reads tunnel bytes into buffer, handing the peer credit for them.
// .Pending: nothing buffered yet. .EOF: the peer finished (END_STREAM).
// .Peer_Reset: the peer reset the stream (h2_tunnel_failure has its code).
// .Handle_Closed: the tunnel closed here.
h2_tunnel_read :: proc(t: ^H2_Tunnel, buffer: []u8) -> (int, Error) {
	state, error := h2_tunnel_get(t)

	if error != nil {
		return 0, error
	}

	if state.remote_reset {
		return 0, .Peer_Reset
	}

	if state.head_pending {
		return 0, .Pending
	}

	n := h2_input_read(state.driver, &state.input, buffer)

	if n > 0 {
		// Compare later readiness with what the reader left: input that
		// refills to the same count is a change.
		state.readiness = h2_tunnel_readiness(state)
		return n, {}
	}

	if state.reset_sent { return 0, .Handle_Closed }

	if (state.closed && h2_input_bytes(state.driver, &state.input) == 0 && !state.input.end) {
		return 0, .Handle_Closed
	}

	if len(buffer) == 0 && h2_input_bytes(state.driver, &state.input) > 0 {
		return 0, {}
	}

	if state.input.end && h2_input_bytes(state.driver, &state.input) == 0 {
		return 0, .EOF
	}

	return 0, .Pending
}

// Sends a prefix of data, at most the frame payload size (16 KiB by default),
// and returns its length. .Pending: the stream's previous frame has not left
// yet; the tunnel's readiness changes when it has. .Wrong_Phase after
// h2_tunnel_finish; .Handle_Closed after a reset here; .Peer_Reset after a peer
// reset.
h2_tunnel_write :: proc(t: ^H2_Tunnel, data: []u8) -> (int, Error) {
	state, error := h2_tunnel_get(t)

	if error != nil {
		return 0, error
	}

	if state.remote_reset {
		return 0, .Peer_Reset
	}

	if state.fin_sent {
		return 0, .Wrong_Phase
	}

	if state.closed || state.reset_sent {
		return 0, .Handle_Closed
	}

	if state.head_pending {
		return 0, .Pending
	}

	if len(data) == 0 {
		return 0, {}
	}

	d := state.driver
	// What the window must hold before the write goes, until a write goes:
	// readiness judges by it too, so the credit that lets it go wakes the
	// step that waits for it.
	state.write_need = len(data)
	room := h2_tunnel_room(state, true)

	if room == 0 {
		return 0, .Pending
	}

	amount := min(len(data), room)
	chunk, copied := owned.copy_bounded(data[:amount], amount, d.allocator)

	if copied != nil {
		cause, _ := copied.(mem.Allocator_Error)

		return 0, cause if cause != nil else mem.Allocator_Error.Out_Of_Memory
	}

	sent := http2.connection_send_data(&d.engine, state.handle, &chunk, false)

	if sent != nil {
		owned.destroy(&chunk)
		if sent == http2.HTTP2_Error.Limit_Exceeded {
			state.dirty = true
			return 0, .Pending
		}

		return 0, h2_engine_error(sent)
	}

	state.write_need = 0

	if d.hooks.pool_took != nil {
		d.hooks.pool_took(d.hooks.owner, state)
	}

	// As after a read: the room this write took coming back is a change.
	state.readiness = h2_tunnel_readiness(state)

	return amount, {}
}

// Ends the tunnel's output with END_STREAM. Reading goes on until the peer
// finishes too; the tunnel closes once both sides finished and the output
// drained. .Pending: retry (the step or handler runs again).
h2_tunnel_finish :: proc(t: ^H2_Tunnel) -> Error {
	state, error := h2_tunnel_get(t)

	if error != nil {
		return error
	}

	if state.fin_sent {
		return {}
	}

	if state.remote_reset {
		return .Peer_Reset
	}

	if state.closed || state.reset_sent {
		return .Handle_Closed
	}

	if state.head_pending {
		return .Pending
	}

	d := state.driver
	empty: owned.Chunk
	empty, _ = owned.copy_bounded(nil, 0, d.allocator)
	sent := http2.connection_send_data(&d.engine, state.handle, &empty, true)

	if sent != nil {
		owned.destroy(&empty)
		if sent == http2.HTTP2_Error.Limit_Exceeded {
			state.dirty = true
			return .Pending
		}

		return h2_engine_error(sent)
	}

	state.fin_sent = true

	return {}
}

// Resets the tunnel's stream with code (an HTTP/2 error code) and closes the
// tunnel. Unread input is dropped.
h2_tunnel_reset :: proc(t: ^H2_Tunnel, code: u32) {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_reset") {
		return
	}

	state, error := h2_tunnel_get(t)

	if error != nil || state.closed {
		return
	}

	d := state.driver
	_ = http2.connection_reset(&d.engine, state.handle, http2.Error_Code(code))
	state.reset_sent, state.closed = true, true
	h2_input_discard(d, &state.input)
	h2_driver_remember(d, state.handle)
}

// The input buffered and not yet read, and whether the peer finished after it.
h2_tunnel_readable :: proc(t: ^H2_Tunnel) -> (bytes: int, remote_fin: bool) {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_readable") {
		return 0, false
	}

	state, error := h2_tunnel_get(t)

	if error != nil {
		return 0, false
	}

	return h2_input_bytes(state.driver, &state.input), state.input.end
}

// The bytes a write would hand the engine now: the frame payload size, or the
// peer's open flow-control window (the stream's or the connection's, the
// smaller) when that is smaller, when the stream has no frame waiting to
// leave and the send pool takes a chunk for it now; 0 otherwise, without a
// window, or once the output ended. A frame still waiting makes the next
// write .Pending until it left. 0 may also mean "not this tunnel's turn":
// requests or tunnels wait for the pool's chunks before it. Only a write
// joins that queue (its .Pending); asking here does not, and the tunnel's
// readiness changes when its turn comes.
h2_tunnel_writable :: proc(t: ^H2_Tunnel) -> int {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_writable") {
		return 0
	}

	state, error := h2_tunnel_get(t)

	if error != nil {
		return 0
	}

	return h2_tunnel_room(state)
}

// Attaches step: the connection's resume loop calls it on the connection task
// after dispatching events and before flushing, whenever the tunnel's
// readiness changes, and once more when the tunnel closes, before the
// handler sees request.closed (a reset or the connection ending included). Nil
// detaches.
h2_tunnel_attach :: proc(t: ^H2_Tunnel, step: H2_Tunnel_Step, user: rawptr) {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_attach") {
		return
	}

	state, error := h2_tunnel_get(t)

	if error != nil {
		return
	}

	state.step, state.step_user = step, user
	state.dirty = true
	if step == nil {
		state.wake_at = {}
	}
}

// Steps the tunnel's attached step once deadline passed, for a session's own
// timers (idle, ping, close): the connection wakes at the earliest such
// deadline of its tunnels. A past deadline steps it at the next pass, which is
// how work queued outside the step (a send from a handler) is flushed. Zero
// clears it; detaching the step clears it too. On the connection task.
h2_tunnel_wake_at :: proc(t: ^H2_Tunnel, deadline: Deadline) {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_wake_at") {
		return
	}

	state, error := h2_tunnel_get(t)

	if error != nil {
		return
	}

	h2_tunnel_wake_set(state, deadline)
}

// ---------------------------------------------------------------------------
// The connection core both HTTP/2 facades share (the server here, the client
// in http2_client.odin): the engine, the Stream, the ingress buffer, the event pump,
// the tunnel registry, flush, lifecycle, reaping, output writing and the
// waits. A role plugs in through H2_Driver_Hooks.

H2_PASSES :: 8
// The steps of one h2_server_resume: each runs passes and then waits, and the
// resume steps on while the wait finds progress (h2_driver_wait_step).
H2_STEPS :: 8
// The steps of one response h2_server_outputs takes in a row: its head, a
// DATA frame and its end.
H2_OUTPUT_STEPS :: 3
H2_HANDLER_YIELDS :: 4
// The freed request records a connection keeps for its next requests.
H2_SPARE_STREAMS :: 8
// The resumes in a row whose output waits for the input left after the feed's
// yield (h2_driver_output_held).
H2_HELD_RESUMES :: 16
H2_REFILL_TOKENS :: 50
H2_LIFECYCLE_WORK :: 32
H2_REAP_ROUNDS :: 8

H2_Event_Outcome :: enum {
	// The driver releases the event (returning any DATA credit).
	Release,
	// The hook took the event's owner (connection_data_take).
	Taken,
	// The hook cannot take it yet: it stays at the head of the queue.
	Deferred,
}

H2_Driver_Hooks :: struct {
	owner:   rawptr,
	// An event for anything but a tunnel's DATA, END_STREAM or reset.
	event:   proc(owner: rawptr, view: http2.Event_View) -> H2_Event_Outcome,
	// A tunnel without a step changed readiness, closed, or its step detached.
	tunnel:  proc(owner: rawptr, state: ^H2_Tunnel_State),
	// The role has a stream still open: the connection is not idle.
	streams: proc(owner: rawptr) -> bool,
	// The connection's output rule (output_rate): rated, a stream that keeps
	// it has frames queued for the Stream (a refused write is then charged);
	// busy, one has response octets waiting anywhere (while none does, the
	// measure starts over). nil never.
	rated:   proc(owner: rawptr) -> bool,
	busy:    proc(owner: rawptr) -> bool,
	// Whether a tunnel may take a send pool chunk now (h2_tunnel_room):
	// room says the pool has one; wants says a write asks for it, and a
	// refused one waits its turn; blocked says the engine holds its write
	// back whatever the pool's room (h2_tunnel_blocked), so it may not take
	// one, and keeps its turn for when it is free. pool_took: the tunnel took
	// the chunk. nil: a tunnel takes a chunk whenever the pool has one and it
	// is not blocked.
	pool_admit:   proc(owner: rawptr, state: ^H2_Tunnel_State, room, wants, blocked: bool) -> bool,
	pool_took:    proc(owner: rawptr, state: ^H2_Tunnel_State),
}

H2_Driver_Config :: struct {
	role:                                     http2.Role,
	limits:                                   H2_Limits,
	options:                                  http2.Engine_Options,
	// The parent scope; nonzero scope_limits open a child the driver owns.
	scope:                                    budget.Scope,
	scope_limits:                             budget.Limits,
	ingress_bytes:                            int,
	// A zero idle_timeout never closes the connection for being idle (the
	// client's choice). settings_timeout also bounds a frame or a header
	// block the peer began (h2_driver_frame_progress).
	idle_timeout, settings_timeout:           time.Duration,
	close_timeout:                            time.Duration,
	// The output's minimum rate, octets a second, once measured for
	// output_grace (hooks.rated says when it applies); zero or less is none.
	output_rate:                              int,
	output_grace:                             time.Duration,
	tunnels:                                  int,
	allocator:                                mem.Allocator,
}

H2_Driver :: struct {
	engine:                                     http2.Connection,
	role:                                       http2.Role,
	stream:                                     ^Stream,
	runtime:                                    ^Runtime,
	task:                                       ^Task,
	allocator:                                  mem.Allocator,
	limits:                                     H2_Limits,
	hooks:                                      H2_Driver_Hooks,
	signal:                                     Signal,
	ingress:                                    []u8,
	ingress_len:                                int,
	// Over a TLS Stream with records, ingress is one of them, taken when a
	// read may bring octets and given back, with the octets it held zeroed,
	// once they were fed (h2_driver_ingress_take): a connection waiting for
	// its peer holds none. ingress_bytes is its length, ingress_seen the most
	// it held since it was taken. Otherwise ingress is the driver's own.
	ingress_lazy:                               bool,
	// A lazy ingress the records' pool had no unit for: the driver reads
	// nothing until the pool's wake (plan 148, 4.4), holding no record.
	ingress_waits:                              bool,
	// The standing charge of a lazy ingress on its allocator's scope.
	ingress_lease:                              budget.Lease,
	ingress_bytes:                              int,
	ingress_seen:                               int,
	// Scratch for one field section: the engine copies it before returning.
	// Both start small and grow, up to fields_max and names_max, when a
	// section needs more (h2_driver_response_fields).
	fields:                                     []hpack.Field,
	names:                                      []u8,
	fields_max, names_max:                      int,
	tunnels:                                    []^H2_Tunnel_State,
	// One past the last slot of tunnels in use (h2_driver_tunnel_slots): a
	// tunnel takes the first free slot. tunnels grows up to tunnels_max.
	tunnels_high:                               int,
	tunnels_max:                                int,
	// Finished streams for connection_reap; grows up to reap_max.
	reap:                                       []http2.Stream_Handle,
	reap_count:                                 int,
	reap_max:                                   int,
	idle_timeout, settings_timeout:             time.Duration,
	close_timeout:                              time.Duration,
	// Unproductive-frame tokens are refilled from here, per whole second.
	refill_at:                                  Deadline,
	// Armed at the start and when the last stream closes; only expires while
	// no stream is open, and nothing the peer sends re-arms it.
	idle_deadline, settings_deadline:           Deadline,
	// Set while the peer has begun a frame or a header block that has not all
	// arrived: settings_timeout from its start (frames_seen counts the frames
	// that completed, so the next one gets a bound of its own).
	frame_deadline:                             Deadline,
	frames_seen:                                u64,
	// Set once the connection closes: bounds the GOAWAY flush.
	close_deadline:                             Deadline,
	// Set while output waits on a Stream that takes nothing: the next tick of
	// the write stall's account (http.Rate_Account, no rate), begun at the
	// refusal that began the stall, whose time charged must stay under
	// close_timeout. A tick charges at most http.RATE_TICK, so time the task
	// was not running is not the peer's.
	write_deadline:                             Deadline,
	stall:                                      http.Rate_Account,
	// The output's minimum-rate rule over one busy period (hooks.rated): its
	// account (http.Rate_Account), whether the Stream refuses writes now and
	// whether a frame of a stream that keeps the rule is among them (the
	// account's gate), and when it must be ticked next.
	output_rate:                                i64,
	output_grace:                               time.Duration,
	output:                                     http.Rate_Account,
	output_blocked:                             bool,
	output_charged:                             bool,
	output_check:                               Deadline,
	engine_ready, failed, peer_gone, shutdown:  bool,
	transport_failed, closing, aborted:         bool,
	stream_closed:                              bool,
	// Why the connection ended, first wins (h2_client_failure,
	// h2_server_failure): the Stream's Error with its cause, the engine's
	// failure, a timeout, the peer's close.
	error:                                      Error,
	// The engine's terminal error and the peer's GOAWAY code.
	engine_error:                               http2.Error,
	// The reason of the latest budget refusal of a request's own copy (its
	// trailers), for h2_server_failure; the connection goes on.
	budget_failure:                             budget.Scope_Error,
	goaway_code:                                u32,
	// The closed Stream settled, or stream_teardown gave up waiting for it.
	stream_settled:                             bool,
	// Work is left that this resume will not do: a handler kept yielding
	// (H2_HANDLER_YIELDS), a tunnel's step did, or the engine refused a frame
	// for a full queue (Limit_Exceeded). The pass loop stops and the resume
	// ends with .Yield, so other tasks run before the task does again. The
	// engine's own leftover work (its feed, flush and lifecycle budgets) is
	// not this: it is progress for the next pass (fed_yield, h2_driver_engine).
	yield:                                      bool,
	// The engine's flush or lifecycle left work over in this pass
	// (h2_driver_more).
	engine_more:                                bool,
	// The feed yielded in this pass: the engine took part of the input read
	// and wants the rest in the next pass. A pass that fed is progress, so
	// the next pass runs in this resume; with the passes spent, the resume
	// yields.
	fed_yield:                                  bool,
	// The resumes in a row that ended on the feed's yield without a write
	// (h2_driver_output_held).
	held_resumes:                               int,
	// The pump stopped at an event a stream could not take yet.
	deferred:                                   bool,
	// The scope the engine and the requests charge: the configured scope, or
	// the child the driver opened (scope_owned) with its limits.
	scope:                                      budget.Scope,
	scope_owned:                                bool,
	// The last feed made progress: after the peer's end, input already read
	// is still fed before the connection counts as finished.
	fed:                                        bool,
	// A write failed (the peer reset or closed the connection): nothing more
	// is written, but what the peer sent before it went is still read, up to
	// its end or a failed read, bounded by close_timeout.
	write_failed:                               bool,
	// peer_gone came from the peer's GOAWAY with an error code: the peer
	// ends the connection, but may still send (a PING, a SETTINGS ack) and
	// read until its end, so the close lingers (h2_driver_abortive).
	peer_goaway:                                bool,
	// Octets the Stream took (h2_driver_write), and the writes that took
	// them; h2_server_stats reads them from any thread.
	bytes_sent, writes:                         u64,
	// In a pass of the server's resume loop, the clock h2_driver_now read
	// first and keeps; zero until it reads it, and again after a handler ran
	// (h2_driver_forget_clock).
	clock:                                      Deadline,
	// A pass of the server's resume loop is under way.
	passing:                                    bool,
	// The Date field of the second the driver last formatted, and the time
	// on its clock (h2_driver_now) at which that second ends: until then a
	// response's Date is this text, with no read of the wall clock
	// (h2_driver_date).
	date:                                       HTTP_Date_Cache,
	date_until:                                 Deadline,
}

// A stream's received body: the engine holds the octets in the stream's
// receive buffer until they are read (http2.connection_read), and the
// stream's receive window bounds them; the role keeps the stream's handle and
// whether the peer ended it. The zero value is an empty input.
H2_Input :: struct {
	handle: http2.Stream_Handle,
	// The peer ended its side (END_STREAM).
	end:    bool,
}

H2_Tunnel_Readiness :: struct {
	bytes:                   int,
	end, writable, closed:   bool,
}

H2_Tunnel_State :: struct {
	view:                                       H2_Tunnel,
	driver:                                     ^H2_Driver,
	handle:                                     http2.Stream_Handle,
	// The role's stream this tunnel belongs to.
	owner:                                      rawptr,
	input:                                      H2_Input,
	step:                                       H2_Tunnel_Step,
	step_user:                                  rawptr,
	// Client only: the response head has not arrived. Reads and
	// writes are .Pending; a non-2xx head closes the tunnel.
	head_pending:                               bool,
	// Client only: a non-2xx head closed it. The stream's events go to the
	// role, which reads the response body through its exchange.
	refused:                                    bool,
	remote_reset, fin_sent, reset_sent, closed: bool,
	// The HTTP/2 error code of the peer's RST_STREAM (h2_tunnel_failure).
	reset_code:                                 u32,
	// Run the step (or tell the role) at the next tunnel pass.
	dirty:                                      bool,
	readiness:                                  H2_Tunnel_Readiness,
	// h2_tunnel_wake_at: step the attached step once this passed.
	wake_at:                                    Deadline,
	// The octets of the last write asked for, until a write goes: the send
	// window it waits for is no more than this (h2_tunnel_window_least).
	write_need:                                 int,
}

h2_driver_init :: proc(
	d: ^H2_Driver,
	task: ^Task,
	stream: ^Stream,
	config: H2_Driver_Config,
	hooks: H2_Driver_Hooks,
) -> Error {
	allocator := config.allocator
	d^ = {
		role             = config.role,
		stream           = stream,
		runtime          = task.runtime,
		task             = task,
		allocator        = allocator,
		limits           = config.limits,
		hooks            = hooks,
		idle_timeout     = config.idle_timeout,
		settings_timeout = config.settings_timeout,
		close_timeout    = config.close_timeout,
		output_rate      = i64(max(config.output_rate, 0)),
		output_grace     = config.output_grace,
	}

	http.rate_begin(&d.output, d.output_rate, d.output_grace)
	d.scope = config.scope
	if budget.managed(config.scope) && config.scope_limits != {} {
		child, refused := budget.create_child(config.scope, config.scope_limits)

		if refused != .None {
			d^ = {}
			return budget_failure(refused)
		}

		d.scope, d.scope_owned = child, true
	}

	failed := false
	allocation: mem.Allocator_Error
	d.ingress_bytes = config.ingress_bytes
	// Lazy only from a pool's records and when no budget pays for the
	// driver's allocations: the pool's buffer is then charged to no scope,
	// as the ingress allocated here was not (tls_record_take_uncharged).
	d.ingress_lazy =
		stream._tls != nil &&
		tls_record_source(stream._tls.records) != nil &&
		config.ingress_bytes <= TLS_RECORD_BYTES
	// A budget's allocator paid for the ingress allocated here for the
	// connection's life: that charge stands as a lease on its scope, so the
	// pooled ingress, taken per read, needs nothing more of a full scope.
	if d.ingress_lazy && budget_charging_allocator(allocator) {
		scope, _ := budget.allocator_scope(allocator)
		refused: budget.Scope_Error
		cost := budget.Cost {
			bytes = u64(config.ingress_bytes),
		}

		d.ingress_lease, refused = budget.reserve(scope, cost)
		failed = failed || refused != .None
	}

	if !d.ingress_lazy {
		d.ingress, allocation = make([]u8, config.ingress_bytes, allocator)
		failed = failed || allocation != nil
	}

	// What an idle server connection holds: room for a small response's
	// section, a few finished streams and no tunnel. Each grows to its bound
	// on demand. A client builds its requests' sections in place
	// (h2_client_fields), so its scratch is whole from the start.
	d.fields_max = config.limits.header_fields + 3
	d.names_max = max(config.limits.header_list_bytes, 256)
	fields_initial, names_initial := d.fields_max, d.names_max

	if config.role == .Server {
		fields_initial = min(H2_FIELDS_INITIAL, d.fields_max)
		names_initial = min(H2_NAMES_INITIAL, d.names_max)
	}

	d.fields, allocation = make([]hpack.Field, fields_initial, allocator)
	failed = failed || allocation != nil
	d.names, allocation = make([]u8, names_initial, allocator)
	failed = failed || allocation != nil
	d.tunnels_max = config.tunnels
	d.reap_max = max(2, 2 * config.limits.streams)
	d.reap, allocation = make([]http2.Stream_Handle, min(H2_REAP_INITIAL, d.reap_max), allocator)
	failed = failed || allocation != nil
	if failed {
		h2_driver_free(d)
		return mem.Allocator_Error.Out_Of_Memory
	}

	capacity := config.options.max_stream_capacity.? or_else max(2, 2 * config.limits.streams)
	engine := http2.Config {
		role                    = config.role,
		limits                  = config.limits,
		initial_stream_capacity = min(8, capacity),
		scope                   = d.scope,
	}

	if error := http2.connection_init(&d.engine, engine, config.options, allocator); error != nil {
		h2_driver_free(d)
		return h2_engine_error(error)
	}

	d.engine_ready = true
	signal_error: Error
	d.signal, signal_error = signal_create(d.runtime, task)
	if signal_error != nil {
		_ = http2.connection_destroy(&d.engine)
		h2_driver_free(d)
		return signal_error
	}

	now := h2_driver_after(d, 0)
	d.refill_at = now
	d.idle_deadline = h2_driver_idle(d)
	d.settings_deadline = h2_driver_after(d, d.settings_timeout)

	return {}
}

// Releases the engine, the signal and the buffers. Every tunnel must have
// been released by its role.
h2_driver_destroy :: proc(d: ^H2_Driver) {
	for &state in d.tunnels {
		if state != nil {
			h2_tunnel_release(d, state)
		}
	}

	if d.engine_ready {
		// End every borrow first.
		if view, borrowed := http2.connection_output_front(&d.engine); borrowed {
			_ = http2.connection_output_advance(&d.engine, view.token, 0)
		}

		for _ in 0 ..< max(1, d.limits.events) {
			event, ok := http2.connection_poll(&d.engine)

			if !ok {
				break
			}

			_ = http2.connection_event_release(&d.engine, event.token)
		}

		_ = http2.connection_destroy(&d.engine)
		d.engine_ready = false
	}

	if d.signal != {} {
		signal_detach(d.signal)
		signal_release(&d.signal)
	}

	h2_driver_free(d)
}

h2_driver_free :: proc(d: ^H2_Driver) {
	allocator := d.allocator

	if d.ingress_lazy {
		h2_driver_ingress_give(d)
		budget.release(&d.ingress_lease)
	} else {
		delete(d.ingress, allocator)
	}

	delete(d.fields, allocator)
	delete(d.names, allocator)
	delete(d.tunnels, allocator)
	delete(d.reap, allocator)
	d.ingress, d.fields, d.names, d.tunnels, d.reap = nil, nil, nil, nil, nil
	if d.scope_owned {
		budget.release_scope(&d.scope)
		d.scope_owned = false
	}

	d.scope = {}
}

// Every body chunk the server and client facades submit is frame_payload_bytes
// long, and a send pool that cannot hold one refuses each as "retry when the
// queue drains": a body would wait out its deadline. The engine's own limits
// stay free of this, since callers of its API choose their chunk sizes.
h2_limits_send_pool_valid :: proc(limits: H2_Limits) -> bool {
	return limits.retained_body_bytes >= limits.frame_payload_bytes
}

// The stream limit a connection's budget allows: the child's with nonzero
// limits, else the scope's own. managed is false for an unmanaged scope; ok
// is false when the scope cannot be read.
h2_scope_streams :: proc(
	scope: Budget_Scope,
	limits: Budget_Limits,
) -> (streams: u64, managed: bool, ok: bool) {
	if !budget.managed(scope) {
		return 0, false, true
	}

	if limits != {} {
		return limits.streams, true, true
	}

	view, error := budget.snapshot(scope)

	if error != .None {
		return 0, true, false
	}

	return view.limits.streams, true, true
}

// The engine errors that mean the connection is broken (Saba 706-720): the
// peer's violation, or a call the driver got wrong. A bound reached, a close
// and a refusal of memory or budget are not.
h2_driver_fatal :: proc(error: http2.Error) -> bool {
	switch cause in error {
	case http2.HTTP2_Error:
		switch cause {
		case .None, .Limit_Exceeded, .Closed, .Header_Section_Oversized:
			return false
		case .Invalid_Config, .Invalid_State, .Invalid_Input, .Destination_Undersized,
			.Overlapping_Buffers:
			return true
		}
	case http2.Error_Code:
		return true
	case mem.Allocator_Error, budget.Scope_Error:
		return false
	}

	return false
}

h2_engine_error :: proc(error: http2.Error) -> Error {
	switch cause in error {
	case http2.HTTP2_Error:
		switch cause {
		case .None:
			return {}
		case .Closed:
			return .Handle_Closed
		case .Limit_Exceeded, .Header_Section_Oversized:
			return .Capacity
		case .Invalid_Config, .Invalid_Input:
			return General_Error.Invalid_Config
		case .Invalid_State:
			return .Wrong_Phase
		case .Destination_Undersized, .Overlapping_Buffers:
			return internal_fault()
		}
	case http2.Error_Code:
		return protocol_failed()
	case mem.Allocator_Error:
		return cause
	case budget.Scope_Error:
		// A bound reached; a budget's refusal keeps its reason in
		// h2_server_failure.
		return .Capacity
	}

	return {}
}

// The engine's terminal error as the connection's Error: the peer broke the
// protocol (h2_server_failure says how), or a local resource ran out.
h2_terminal_error :: proc(error: http2.Error) -> Error {
	if mapped := h2_engine_error(error); mapped != nil && mapped != .Handle_Closed {
		return mapped
	}

	return protocol_failed()
}

// Keeps why the connection ended: the first Error wins.
h2_driver_record :: proc(d: ^H2_Driver, error: Error) {
	if d.error == nil {
		d.error = error
	}
}

// The transport under the connection failed with error.
h2_driver_lost :: proc(d: ^H2_Driver, error: Error) {
	d.peer_gone, d.transport_failed = true, true
	h2_driver_record(d, error)
}

// The connection's clock. In a pass of the server's resume loop it is the
// pass's first read, until a handler runs and again after, so the deadlines
// a pass sets and judges share one read of the system clock: a deadline is
// judged late by at most the pass's own time, as the runtime's timers already
// wait for the callback to end. A pass that sets and judges none reads none.
// Elsewhere it reads the clock.
h2_driver_now :: proc(d: ^H2_Driver) -> Deadline {
	if !d.passing {
		return deadline_after(d.runtime, 0)
	}

	if d.clock == {} {
		d.clock = deadline_after(d.runtime, 0)
	}

	return d.clock
}

// Drops the pass's clock read, and the worker's that socket operations use
// (rt.operation_now): the next deadline set counts from a read after this
// point, never from an earlier one.
h2_driver_forget_clock :: proc(d: ^H2_Driver) {
	if d.passing {
		d.clock = {}
		rt.worker_clock_forget()
	}
}

// The deadline duration after h2_driver_now, as deadline_after makes it.
h2_driver_after :: proc(d: ^H2_Driver, duration: time.Duration) -> Deadline {
	now := h2_driver_now(d)

	if duration <= 0 {
		return now
	}

	return { at = now.at + min(i64(duration), max(i64) - now.at), epoch = now.epoch }
}

// Whether deadline passed by h2_driver_now, as deadline_expired judges it.
h2_driver_expired :: proc(d: ^H2_Driver, deadline: Deadline) -> bool {
	if deadline == {} {
		return false
	}

	if d.runtime == nil || deadline.epoch != d.runtime.epoch {
		return true
	}

	return h2_driver_now(d).at >= deadline.at
}

// The Date field of a response sent now: the IMF-fixdate of the second that
// holds h2_driver_now, formatted from the wall clock once a second
// (server_date_clock). Within the second it formatted, the driver's own
// clock tells that the second has not ended, so a pass that already read
// that clock reads no other, as h2o stamps a loop's responses with the time
// it read once for the loop. A step of the wall clock shows in the field at
// the next second's end, at most a second later.
h2_driver_date :: proc(d: ^H2_Driver) -> string {
	now := h2_driver_now(d)

	if d.date_until.epoch != now.epoch || now.at >= d.date_until.at {
		wall := server_date_clock()
		http.date_format(d.date.text[:], wall)
		d.date.second = time.to_unix_seconds(wall)
		into := wall._nsec %% i64(time.Second)
		d.date_until = { at = now.at + (i64(time.Second) - into), epoch = now.epoch }
	}

	assert(d.date.text[len(d.date.text) - 1] == 'T')
	return string(d.date.text[:])
}

// The shape of a Date field, for measuring a response's section without the
// time: a field the server adds is http.DATE_LENGTH octets of this kind.
H2_DATE_SHAPE :: "Thu, 01 Jan 1970 00:00:00 GMT"
#assert(len(H2_DATE_SHAPE) == http.DATE_LENGTH)

// Remembers a finished stream for connection_reap (Saba 237-253): true when
// the stream is on the list, false when the list could not take it.
h2_driver_remember :: proc(d: ^H2_Driver, handle: http2.Stream_Handle) -> bool {
	if handle.stream_id == 0 {
		return false
	}

	for index in 0 ..< d.reap_count {
		if d.reap[index] == handle {
			return true
		}
	}

	if d.reap_count == len(d.reap) && len(d.reap) < d.reap_max {
		rejected := budget_rejections(d.allocator)

		// A finished stream that is not remembered is never reaped, and its
		// metadata would stay: the connection ends instead.
		if !h2_grow(&d.reap, min(2 * len(d.reap), d.reap_max), d.allocator) {
			failure, refusal := allocation_failure_budget(d.allocator, .Out_Of_Memory, rejected)

			if refusal != .None && d.budget_failure == .None {
				d.budget_failure = refusal
			}

			d.failed = true
			h2_driver_record(d, failure)
			return false
		}
	}

	if d.reap_count < len(d.reap) {
		d.reap[d.reap_count] = handle
		d.reap_count += 1
		return true
	}

	return false
}

// Returns finished streams' metadata to the engine (Saba h2_settle 257-290).
h2_driver_reap :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready || d.failed {
		return false
	}

	progress := false

	for _ in 0 ..< H2_REAP_ROUNDS {
		kept := 0
		released := false

		for index in 0 ..< d.reap_count {
			handle := d.reap[index]

			if http2.connection_reap(&d.engine, handle) == .Invalid_State {
				d.reap[kept] = handle
				kept += 1
				continue
			}

			released = true
		}

		d.reap_count = kept
		if !released {
			break
		}

		progress = true
	}

	return progress
}

h2_driver_output_pending :: proc(d: ^H2_Driver) -> bool {
	status, ok := http2.connection_output_status(&d.engine)

	return ok && (status.count > 0 || status.borrowed)
}

// Whether a pass that ends the resume on a yield leaves its output for the
// next resume. Only while the feed's yield left input to take, which the next
// resume takes at once: the responses to a burst of requests then share a
// write. Never for more than H2_HELD_RESUMES resumes in a row, so a peer that
// keeps sending does not hold the connection's output back, and never for any
// other yield (a handler's, a full queue's): that one may repeat with no input
// at all.
h2_driver_output_held :: proc(d: ^H2_Driver) -> bool {
	return d.fed_yield && d.ingress_len > 0 && d.held_resumes < H2_HELD_RESUMES
}

// Whether a pass writes the queued output now (h2_server_pass): when it
// found nothing else to do, when it ends the resume and no burst of input
// holds the output (h2_driver_output_held), when a whole write's worth waits,
// or when a control frame does.
h2_driver_write_due :: proc(d: ^H2_Driver, progress, ends: bool) -> bool {
	return(
		!progress ||
		ends && !h2_driver_output_held(d) ||
		h2_driver_output_full(d) ||
		h2_driver_output_control(d) \
	)
}

// Whether a control frame waits in the output (Output_Status.control).
h2_driver_output_control :: proc(d: ^H2_Driver) -> bool {
	status, ok := http2.connection_output_status(&d.engine)

	return ok && status.control > 0
}

// Whether the queued output fills a write (connection_output_gather's parts).
h2_driver_output_full :: proc(d: ^H2_Driver) -> bool {
	status, _ := http2.connection_output_status(&d.engine)

	return status.count >= min(status.limit, http2.OUTPUT_GATHER_PARTS / 2)
}

// Begins the GOAWAY sequence; retried while SETTINGS are in flight (Saba
// h2_shutdown 226-235). With barrier (h2_server_shutdown) it takes the two
// steps RFC 9113 section 6.8 says a server SHOULD, as Cowboy and Envoy do:
// GOAWAY (NO_ERROR) with 2^31-1 and a PING, then, once the PING's answer
// shows the client saw it (one round trip), GOAWAY with the last stream it
// processed, so a request the client sent in that round trip is served
// instead of refused. Otherwise it sends that last GOAWAY at once: a client
// (no stream the server opens can race it), a server answering the peer's
// GOAWAY, and one closing an idle or aged connection, whose client may not
// answer a PING. Frames on streams above the
// last ID are ignored (the peer sees them as not processed and may retry
// them). A peer that never answers the PING holds the final GOAWAY back, not
// the close: close_timeout and the drain deadline bound it as before. The
// connection closes once the streams it kept have ended (h2_driver_finished).
h2_driver_shutdown :: proc(d: ^H2_Driver, barrier := false) {
	if !d.engine_ready || d.shutdown || d.failed {
		return
	}

	error := http2.connection_shutdown_begin(&d.engine, barrier = barrier)

	if error == nil || error == http2.HTTP2_Error.Closed {
		d.shutdown = true
	}
}

// Takes a lazy driver's ingress from its Stream's records (charged and
// counted as they are, or allocated when the worker has no spare). False when
// the records refuse it, which fails the read as a failed allocation would.
h2_driver_ingress_take :: proc(d: ^H2_Driver) -> bool {
	if d.ingress != nil {
		return true
	}

	buffer := tls_record_take_uncharged(d.stream._tls.records, TLS_RECORD_BYTES)

	if buffer == nil {
		return false
	}

	if d.ingress_waits {
		// The socket's readiness came while the driver read nothing: the
		// next read asks the socket rather than wait for one already past.
		d.ingress_waits = false
		d.stream._tls.direct_dry = false
	}

	d.ingress, d.ingress_seen = buffer[:d.ingress_bytes], 0
	return true
}

// Gives a lazy driver's ingress back, the octets it held zeroed, so the next
// connection to take it sees none of them.
h2_driver_ingress_give :: proc(d: ^H2_Driver) {
	if d.ingress == nil {
		return
	}

	buffer := raw_data(d.ingress)
	crypto.zero_explicit(buffer, max(d.ingress_seen, d.ingress_len))
	d.ingress, d.ingress_len, d.ingress_seen = nil, 0, 0
	tls_record_give_uncharged(d.stream._tls.records, buffer, TLS_RECORD_BYTES)
}

// A lazy ingress the records refused: when their pool had no unit for the
// connection, it waits for one (the pool's wake resumes its task) and reads
// nothing meanwhile, holding no record; true. False for any other refusal,
// which loses the connection.
h2_driver_ingress_wait :: proc(d: ^H2_Driver) -> bool {
	records := d.stream._tls.records

	if records.wait == nil {
		return false
	}

	waits, ok := h2_ingress_wait_rounds(records, h2_driver_ingress_take_user, d)
	d.ingress_waits = d.ingress_waits || waits

	return ok
}

h2_driver_ingress_take_user :: proc(user: rawptr) -> bool {
	return h2_driver_ingress_take(cast(^H2_Driver)user)
}

// Waits for records, or takes them when they are at hand. .Retry found the
// unit at hand; the take after it can still miss it when the turn moved to
// an older waiter meanwhile. Then the wait goes on: each round queues the
// connection or finds the unit, and it queues once a waiter is ahead of
// it. waits: queued (its wake resumes the task); ok: queued or taken; false
// for a refusal, or a take refused round after round.
h2_ingress_wait_rounds :: proc(
	records: TLS_Records,
	take: proc(user: rawptr) -> bool,
	user: rawptr,
) -> (waits: bool, ok: bool) {
	for _ in 0 ..< H2_INGRESS_WAIT_ROUNDS {
		switch records.wait(records.user, TLS_RECORD_BYTES, 1) {
		case .Waiting:
			return true, true
		case .Retry:
			if take(user) {
				return false, true
			}
		case .Refused:
			return false, false
		}
	}

	return false, false
}

// The rounds of wait and take an HTTP/2 ingress tries before it gives up
// (h2_driver_ingress_wait).
H2_INGRESS_WAIT_ROUNDS :: 16

// Reads once into the free end of the ingress buffer (Saba h2_read 530-573).
h2_driver_read :: proc(d: ^H2_Driver) -> bool {
	if d.failed || d.peer_gone || d.closing {
		return false
	}

	if d.ingress_lazy && !h2_driver_ingress_take(d) {
		if !h2_driver_ingress_wait(d) {
			h2_driver_lost(d, mem.Allocator_Error.Out_Of_Memory)
		}

		return false
	}

	room := len(d.ingress) - d.ingress_len

	if room == 0 {
		return false
	}

	n, error := stream_read(d.stream, d.ingress[d.ingress_len:], {})

	if n > 0 {
		// Bytes are not a request: the idle timer runs on (h2_driver_idle).
		d.ingress_len += n
		d.ingress_seen = max(d.ingress_seen, d.ingress_len)
	}

	if d.ingress_lazy && d.ingress_len == 0 {
		// Nothing came: the connection waits for its peer holding no ingress.
		h2_driver_ingress_give(d)
	}

	switch error {
	case nil, .Pending:
	case .EOF:
		d.peer_gone = true
		h2_driver_record(d, error)
	case:
		// A failed read is the transport's failure, not a clean close.
		h2_driver_lost(d, error)
	}

	if error == nil && n == 0 && room > 0 {
		d.peer_gone = true
		h2_driver_record(d, .EOF)
	}

	return n > 0
}

// Feeds buffered input to the engine (Saba h2_feed 575-614), and refills the
// unproductive-frame budget for every whole second since the last refill
// (Saba h2_refill 412-426).
h2_driver_feed :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready {
		return false
	}

	now := h2_driver_after(d, 0)

	if elapsed := now.at - d.refill_at.at; elapsed >= i64(time.Second) {
		seconds := elapsed / i64(time.Second)
		d.refill_at.at += seconds * i64(time.Second)
		tokens := min(seconds * H2_REFILL_TOKENS, i64(d.limits.unproductive_frames))
		_ = http2.connection_unproductive_refill(&d.engine, int(tokens))
	}

	source := d.ingress[:d.ingress_len] if !d.failed else nil
	fed := http2.connection_feed(&d.engine, source, u32(d.limits.work_per_feed))
	progress := false

	if fed.consumed > 0 {
		copy(d.ingress[:], d.ingress[fed.consumed:d.ingress_len])
		d.ingress_len -= fed.consumed
		progress = true

		if d.ingress_lazy && d.ingress_len == 0 {
			h2_driver_ingress_give(d)
		}
	}

	if fed.error != nil && h2_driver_fatal(fed.error) {
		// The engine's error is kept as its Terminal_Event keeps it: the
		// connection may end before the event is pumped.
		d.failed = true
		d.ingress_len = 0
		if d.ingress_lazy {
			h2_driver_ingress_give(d)
		}

		if d.engine_error == nil {
			d.engine_error = fed.error
		}

		h2_driver_record(d, h2_terminal_error(fed.error))
	}

	if fed.status == .Yield {
		// The rest of the input is the next pass's: that pass is progress,
		// not a reason to yield the task.
		d.fed_yield = true
	}

	if fed.status == .Backpressure && fed.reason == .Metadata && h2_driver_grow(d) {
		progress = true
	}

	// Work without input consumed counts only while the engine has more to
	// do (Yield, Backpressure): with nothing to read it reported a unit or
	// two of work on every call (Need_Input), and a connection whose peer
	// stopped reading went on passing, yielding and resuming, thousands of
	// times a second, until its close_timeout.
	d.fed = progress || fed.work_used > 0 && (fed.consumed > 0 || fed.status != .Need_Input)
	h2_driver_frame_progress(d)

	return d.fed
}

// Arms the frame-read deadline when the peer has begun a frame or a header
// block, from the feed that saw its first octet, and clears it once that
// completed. A frame completed and the next begun within one read get a bound
// of their own; octets of the same frame never move it.
h2_driver_frame_progress :: proc(d: ^H2_Driver) {
	progress, ok := http2.connection_receive_progress(&d.engine)

	if !ok {
		return
	}

	if !progress.receiving || d.settings_timeout <= 0 {
		d.frame_deadline = {}
	} else if d.frame_deadline == {} || progress.frames != d.frames_seen {
		d.frame_deadline = h2_driver_after(d, d.settings_timeout)
	}

	d.frames_seen = progress.frames
}

// Doubles the engine's stream metadata, up to its max_stream_capacity: the
// engine starts with 8 slots and refuses a stream once they are taken, the
// peer's (feed backpressure, .Metadata) or this side's own (connection_open,
// .Limit_Exceeded). False when it holds them all already or could not grow.
h2_driver_grow :: proc(d: ^H2_Driver) -> bool {
	stats, ok := http2.connection_stats(&d.engine)

	if !ok || stats.metadata_capacity >= stats.max_stream_capacity {
		return false
	}

	capacity := min(stats.max_stream_capacity, max(2 * stats.metadata_capacity, 1))

	return http2.connection_reserve_streams(&d.engine, capacity) == nil
}

// Polls the engine's events (Saba h2_pump_events 310-410). A tunnel's DATA,
// END_STREAM and reset are handled here; everything else goes to the role. A
// stream takes every DATA event into its input (the driver's entry pool has
// one entry per DATA owner the engine can hand out), whether the application
// reads it or not: what a stream holds unread is bounded by its receive
// window, whose credit is withheld until it is read, and no event of another
// stream waits behind it. An event a hook still answers .Deferred stays at
// the head of the queue, and events behind it wait.
h2_driver_pump :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready {
		return false
	}

	progress := false
	d.deferred = false

	for _ in 0 ..< max(1, d.limits.events) {
		event, ok := http2.connection_poll(&d.engine)

		if !ok {
			break
		}

		outcome := H2_Event_Outcome.Release

		if state := h2_driver_event_tunnel(d, event.payload); state != nil {
			outcome = h2_tunnel_event(d, state, event)
		} else {
			outcome = d.hooks.event(d.hooks.owner, event)
		}

		if outcome == .Deferred {
			if deferred := http2.connection_event_defer(&d.engine, event.token); deferred != nil {
				d.failed = true
				h2_driver_record(d, h2_terminal_error(deferred))
			}

			d.deferred = true
			break
		}

		progress = true
		if data, is_data := event.payload.(http2.Data_Event); is_data {
			// A stream that took the DATA reads it from the engine; one that
			// released it (gone, closed, over its limit) drops it, and its
			// connection credit goes back.
			if outcome == .Release {
				_ = http2.connection_read_drop(&d.engine, data.stream)
			}

			_ = http2.connection_event_release(&d.engine, event.token)
		} else if outcome == .Release {
			_ = http2.connection_event_release(&d.engine, event.token)
		}
	}

	return progress
}

// The tunnel an event's stream belongs to, for the events tunnels handle.
h2_driver_event_tunnel :: proc(d: ^H2_Driver, payload: http2.Event_Payload) -> ^H2_Tunnel_State {
	handle: http2.Stream_Handle
	#partial switch value in payload {
	case http2.Data_Event:
		handle = value.stream
	case http2.Stream_End_Event:
		handle = value.stream
	case http2.Reset_Event:
		handle = value.stream
	case:
		return nil
	}

	if state := h2_tunnel_find(d, handle); state != nil && !state.refused {
		return state
	}

	return nil
}

// Flushes queued frames and runs the engine's lifecycle work (Saba
// h2_pump_engine 686-704). True only on real progress: frames queued for
// h2_driver_write, a shutdown phase reached, or streams the work let the
// driver reap. Both calls count a visit of every open stream as work, even
// with nothing to send or retire, so their work_used alone would keep a
// connection with one quiet stream yielding forever. More work left over
// (.Yield) sets d.engine_more: the next pass runs it (h2_driver_more). Events
// the work queued are the next pump's progress.
h2_driver_engine :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready {
		return false
	}

	before, _ := http2.connection_output_status(&d.engine)
	settings_before, _ := http2.connection_settings_pending(&d.engine)
	phase_before, _ := http2.connection_shutdown_status(&d.engine)
	work := u32(d.limits.work_per_feed)
	flushed := http2.connection_flush(&d.engine, work)
	life := http2.connection_lifecycle(&d.engine, H2_LIFECYCLE_WORK)

	if h2_driver_fatal(flushed.error) || h2_driver_fatal(life.error) {
		d.failed = true
		h2_driver_record(
			d,
			h2_terminal_error(flushed.error if flushed.error != nil else life.error),
		)
	}

	// Work left over (engine_more): the pass loop runs it in the next pass.
	d.engine_more = flushed.status == .Yield || life.status == .Yield

	after, _ := http2.connection_output_status(&d.engine)
	settings_after, _ := http2.connection_settings_pending(&d.engine)
	phase_after, _ := http2.connection_shutdown_status(&d.engine)
	progress :=
		after.count != before.count ||
		after.queued != before.queued ||
		settings_after != settings_before ||
		phase_after.phase != phase_before.phase
	if (flushed.work_used > 0 || life.work_used > 0) && h2_driver_reap(d) {
		progress = true
	}

	return progress
}

// Whether a pass that left engine work over (d.engine_more) runs another:
// the next pass runs that work in this resume. A pass where nothing else moved
// gets one more pass for it; a second such pass in a row yields the task
// (d.yield), as work that waits on something outside the connection (the
// peer) must not cost a pass loop each resume. While the Stream refuses the
// output (d.output_blocked) the work waits on the socket taking it: the
// resume waits for writability instead of yielding to look again (the
// output's room is what a GOAWAY or a reset's RST_STREAM waits for).
// engine_only carries the streak between the passes of one resume.
h2_driver_more :: proc(d: ^H2_Driver, progressed: bool, engine_only: ^bool) -> bool {
	if progressed {
		engine_only^ = false
		return true
	}

	if !d.engine_more || d.yield || d.output_blocked {
		return false
	}

	if engine_only^ {
		d.yield = true
		return false
	}

	engine_only^ = true
	return true
}

// Whether a stream may queue its next chunk, its end or its trailers: nothing
// of it waits to be framed, and none of its frames is queued for the wire,
// or one is and the send pool has room to spare (Stream_Output.lookahead).
// The next frame then waits behind the one being written, so h2_driver_write
// fills a write (over TLS, a 16 KiB record) across the two instead of sending
// the rest of a frame alone. A stream holds at most two chunks, and only while
// the pool keeps room for every active stream's first.
h2_output_room :: proc(output: http2.Stream_Output) -> bool {
	return output.chunks == 0 &&
		!output.end &&
		(output.frames == 0 || output.frames == 1 && output.lookahead)
}

// h2_output_room, and the send pool has room for the chunk now: what a
// writer's readiness reports, so a caller that waits for it is not told to
// write only to be refused with .Pending for the pool's limits.
h2_output_writable :: proc(output: http2.Stream_Output) -> bool {
	return h2_output_room(output) && output.room
}

// Writes the engine's output until the Stream takes no more (Saba h2_write
// 616-684). The queued frames go out together: the engine lends them as parts
// (a DATA frame as its header and its payload) and the Stream writes them in
// one call, one sendmsg over TCP, one 16 KiB record over TLS, so a frame's
// header no longer costs a write, a record and a completion of its own. The
// borrow always ends before returning.
h2_driver_write :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready || d.closing {
		return false
	}

	progress := false
	// The time since the last tick is charged as the gate was then, before
	// what this write moves pays it down.
	h2_driver_output_tick(d)

	for !d.peer_gone && !d.write_failed {
		// As many parts as one TCP write takes.
		parts: [WRITE_PARTS_MAX][]u8 = ---
		token, count := http2.connection_output_gather(&d.engine, parts[:])

		if count == 0 {
			break
		}

		n, error := stream_write_parts(d.stream, parts[:count], {})

		if error == .Pending || (error == nil && n == 0) {
			_ = http2.connection_output_advance(&d.engine, token, 0)
			if stream_waits_for_records(d.stream) {
				// The server waits for its own memory, not the client: no
				// write stall and no rate charge, as nothing is held back.
				h2_driver_stall_end(d)
				if d.output_blocked {
					d.output_blocked = false
					h2_driver_output_tick(d)
				}

				break
			}

			h2_driver_stall_begin(d)
			if !d.output_blocked {
				// The client holds the output back from now, when a frame of
				// a stream that keeps the rule is among what was refused.
				d.output_blocked = true
				d.output_charged = d.hooks.rated != nil && d.hooks.rated(d.hooks.owner)
				h2_driver_output_tick(d)
			}

			break
		}

		if error != nil {
			_ = http2.connection_output_advance(&d.engine, token, 0)
			h2_driver_write_lost(d, error)
			break
		}

		if advanced := http2.connection_output_advance(&d.engine, token, n); advanced != nil {
			d.failed = true
			h2_driver_record(d, h2_terminal_error(advanced))
			break
		}

		h2_driver_stall_end(d)
		if d.output_blocked {
			d.output_blocked = false
			h2_driver_output_tick(d)
		}

		http.rate_pay(&d.output, i64(n))
		intrinsics.atomic_add_explicit(&d.bytes_sent, u64(n), .Relaxed)
		intrinsics.atomic_add_explicit(&d.writes, 1, .Relaxed)
		progress = true
	}

	if !h2_driver_output_pending(d) {
		h2_driver_stall_end(d)
	}

	return progress
}

// The Stream refused a write: a write stall begins, unless one is under way.
// Each stall has an account of its own, so what earlier stalls charged never
// counts against this one.
h2_driver_stall_begin :: proc(d: ^H2_Driver) {
	if d.write_deadline != {} {
		return
	}

	http.rate_begin(&d.stall, 0, 0)
	http.rate_tick(&d.stall, h2_driver_after(d, 0).at, true)
	d.write_deadline = h2_driver_after(d, min(d.close_timeout, http.RATE_TICK))
}

// A write went through, or nothing waits to be written: the write stall ends.
h2_driver_stall_end :: proc(d: ^H2_Driver) {
	d.write_deadline = {}
}

// Ticks a write stall that is due and cuts the connection once it lasted
// close_timeout: the peer stopped reading. Called after h2_driver_write, not
// with the other deadlines: output the peer made room for while the task was
// not running goes first and ends the stall, and only a write the Stream
// still refuses can cut the connection. True on a state change.
h2_driver_write_stall :: proc(d: ^H2_Driver) -> bool {
	if d.write_deadline == {} || d.peer_gone || !h2_driver_expired(d, d.write_deadline) {
		return false
	}

	http.rate_tick(&d.stall, h2_driver_after(d, 0).at, true)
	stalled := d.stall.charged

	if stalled >= d.close_timeout {
		d.peer_gone = true
		h2_driver_record(d, .Deadline_Exceeded)
		return true
	}

	d.write_deadline = h2_driver_after(d, min(d.close_timeout - stalled, http.RATE_TICK))

	return false
}

// The output's minimum-rate rule (H2_Server_Config.response_min_rate). A busy
// period lasts while a stream that keeps the rule has response octets waiting
// (hooks.busy); over it, the time the Stream refused writes with a frame of
// such a stream among them (hooks.rated), as the account's ticks charge it
// (at most one tick between two, however late the task ran), less what the
// octets written cover at the rate, must stay within the grace, with at most
// one grace of credit (http.Rate_Account). Refusals of output that holds only
// opted-out or tunnel frames are not charged, nor is flow control's wait for
// credit (no frame is queued then). A period ends, and the measure with it,
// when no such octets wait: between responses, while handlers produce
// nothing, or while every open stream turned the rule off. True when it
// closed the connection.
h2_driver_output_rate :: proc(d: ^H2_Driver) -> bool {
	d.output_check = {}
	if d.output_rate <= 0 || d.peer_gone {
		return false
	}

	if d.hooks.busy == nil || !d.hooks.busy(d.hooks.owner) {
		http.rate_begin(&d.output, d.output_rate, d.output_grace)
		return false
	}

	if d.output_blocked && !d.output_charged && d.hooks.rated(d.hooks.owner) {
		// A frame of a stream that keeps the rule joined the refused output.
		d.output_charged = true
	}

	if !d.output.waiting && !(d.output_blocked && d.output_charged) {
		// The client was not waited on since the last tick and is not now:
		// a tick would charge nothing and leave nothing to wake for
		// (http.rate_tick, http.rate_next), so the clock is not read.
		return false
	}

	now := h2_driver_output_tick(d)

	if http.rate_failed(d.output) {
		// The client reads the connection slower than the rate.
		d.peer_gone = true
		h2_driver_record(d, .Deadline_Exceeded)
		return true
	}

	if next := http.rate_next(d.output, now); next != 0 {
		d.output_check = h2_driver_after(d, time.Duration(next - now))
	}

	return false
}

// Ticks the output's account (http.rate_tick) on the runtime's clock, with
// the gate as it stands: the Stream refuses output that holds a frame of a
// stream keeping the rule. Returns the clock.
h2_driver_output_tick :: proc(d: ^H2_Driver) -> i64 {
	now := h2_driver_after(d, 0).at
	http.rate_tick(&d.output, now, d.output_blocked && d.output_charged)
	return now
}

// A write failed: the transport failed, but the input still arriving or
// already buffered is read and fed until the peer's end. A peer that ends a
// stream and closes at once can make a write fail before that input was read
// (its socket answers late frames with a reset); dropping the input then would
// turn the stream it ended cleanly, such as a websocket tunnel whose END_STREAM
// is in it, into a reset. close_timeout bounds the wait for the end.
h2_driver_write_lost :: proc(d: ^H2_Driver, error: Error) {
	if d.write_failed {
		return
	}

	d.write_failed, d.transport_failed = true, true
	h2_driver_record(d, error)
	if d.close_deadline == {} {
		d.close_deadline = h2_driver_after(d, d.close_timeout)
	}
}

// Starts closing an idle, failed or finished connection and retires expired
// connection deadlines (Saba h2_check_deadlines 490-528). True only on a
// state change.
h2_driver_deadlines :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready {
		return false
	}

	streams := d.hooks.streams(d.hooks.owner)
	progress := false

	// The idle timer is not re-armed by anything the peer sends without
	// opening a stream (PING, WINDOW_UPDATE, SETTINGS, PRIORITY, unknown
	// frames, a partial frame), nor by the answers it costs: a client that
	// wants a warm idle connection gets idle_timeout, as from Go's server.
	if d.settings_deadline != {} {
		stats, ok := http2.connection_stats(&d.engine)

		if ok && stats.local_settings_pending == 0 {
			d.settings_deadline = {}
		} else if h2_driver_expired(d, d.settings_deadline) {
			d.settings_deadline = {}
			h2_driver_record(d, .Deadline_Exceeded)
			if http2.connection_fail(&d.engine, .Settings_Timeout) == nil {
				progress = true
			}
		}
	}

	if d.close_deadline == {} &&
	   !streams &&
	   (d.shutdown || d.failed || h2_driver_expired(d, d.idle_deadline)) {
		d.close_deadline = h2_driver_after(d, d.close_timeout)
		progress = true
	}

	if d.close_deadline != {} {
		h2_driver_shutdown(d)
		if !d.peer_gone && h2_driver_expired(d, d.close_deadline) {
			// The peer neither read the GOAWAY nor closed.
			d.peer_gone = true
			h2_driver_record(d, .Deadline_Exceeded)
			progress = true
		}
	}

	if d.frame_deadline != {} && !d.peer_gone && h2_driver_expired(d, d.frame_deadline) {
		// The peer began a frame or a header block and did not finish it in
		// settings_timeout: a trickle, whatever streams are open.
		d.frame_deadline = {}
		d.peer_gone = true
		h2_driver_record(d, .Deadline_Exceeded)
		progress = true
	}

	return progress
}

// How the connection's Stream closes: at once (stream_abort) only when the
// peer is gone (its end, a deadline it missed) or the transport failed, since
// then nobody reads what is left. A peer's GOAWAY with an error code ends the
// connection too, but the peer may still send frames behind it.
// A connection the engine failed on a protocol error has queued its GOAWAY
// (RFC 9113 section 5.4.1) and written it by the time it finishes, but the
// peer's input after the offending frame is still unread: closing the socket
// over it answers with a TCP reset, which can discard the GOAWAY from the
// peer's receive queue. It closes with stream_close instead, which shuts the
// write side and reads out the peer until its end or STREAM_CLOSE_LINGER.
h2_driver_abortive :: proc(d: ^H2_Driver) -> bool {
	return (d.peer_gone && !d.peer_goaway) || d.transport_failed
}

// True once the connection has nothing left to do on the wire (Saba
// h2_finished 722-756).
h2_driver_finished :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready {
		return true
	}

	if d.peer_gone {
		// What the peer sent before it went is fed first, while that moves.
		return d.failed || d.ingress_len == 0 || !d.fed
	}

	if d.write_failed {
		// Until the peer's end has been read (h2_driver_write_lost).
		return false
	}

	if h2_driver_output_pending(d) {
		return false
	}

	if d.failed {
		return true
	}

	// A stream the role let go of may still hold output the engine has not
	// framed yet, such as the END_STREAM of a tunnel that ended both ways:
	// closing now would leave the peer a stream that never ended.
	for handle in d.reap[:d.reap_count] {
		if pending, ok := http2.connection_stream_output_pending(&d.engine, handle); ok && pending {
			return false
		}
	}

	if d.hooks.streams(d.hooks.owner) || !d.shutdown {
		return false
	}

	stats, ok := http2.connection_shutdown_status(&d.engine)

	return ok && (stats.phase == .Draining || stats.phase == .Complete || stats.phase == .Aborted)
}

// Steps tunnels whose readiness changed, and closes those whose both sides
// ended. Runs after the event pump and the role's streams, before the flush.
h2_driver_tunnels :: proc(d: ^H2_Driver) -> bool {
	progress := false

	for state in h2_driver_tunnel_slots(d) {
		if state == nil {
			continue
		}

		if state.wake_at != {} && h2_driver_expired(d, state.wake_at) {
			state.wake_at = {}
			state.dirty = true
		}

		if !state.closed {
			if state.remote_reset || state.reset_sent {
				state.closed = true
			} else if state.fin_sent && state.input.end && h2_input_bytes(d, &state.input) == 0 {
				pending, ok := http2.connection_stream_output_pending(&d.engine, state.handle)

				if !ok || !pending {
					state.closed = true
				}
			}
		}

		readiness := h2_tunnel_readiness(state)

		if readiness == state.readiness && !state.dirty {
			continue
		}

		state.readiness = readiness
		state.dirty = false
		progress = true

		if state.step == nil {
			d.hooks.tunnel(d.hooks.owner, state)
			continue
		}

		for call in 0 ..< H2_HANDLER_YIELDS {
			result := state.step(&state.view, state.step_user)

			if result == .Done {
				state.step, state.step_user = nil, nil
				state.wake_at = {}
				break
			}

			if result == .Waiting {
				break
			}

			if call == H2_HANDLER_YIELDS - 1 {
				state.dirty = true
				d.yield = true
			}
		}

		if state.closed && state.step != nil {
			// The step saw the close once; it is detached now.
			state.step, state.step_user = nil, nil
			state.wake_at = {}
		}

		state.readiness = h2_tunnel_readiness(state)
		if state.step == nil {
			d.hooks.tunnel(d.hooks.owner, state)
		}
	}

	return progress
}

// Arms the waits of an open connection and returns .Waiting, or .Yield when
// progress is possible now. Never a fixed sleep: only the Stream's readiness,
// the earliest deadline and the connection's signal wake the task.
h2_driver_wait :: proc(d: ^H2_Driver, deadline: Deadline) -> Resume_Result {
	result, _ := h2_driver_wait_step(d, deadline)

	return result
}

// h2_driver_wait, and whether the Stream made progress the connection can use
// in this resume (a completion, staged data, readiness recorded): the caller
// steps on then, rather than yielding the task to look at its socket again.
// A nil without progress (a deadline that passed, a cancelled task's sleep, a
// requested yield) yields once, so the next resume's checks run.
h2_driver_wait_step :: proc(d: ^H2_Driver, deadline: Deadline) -> (Resume_Result, bool) {
	room := d.ingress_len < len(d.ingress) || d.ingress_lazy && d.ingress == nil && !d.ingress_waits
	read := room && !d.peer_gone && !d.failed
	write := !d.peer_gone && !d.write_failed && h2_driver_output_pending(d)

	if read || write || d.stream._bridge != nil {
		error, progressed := stream_wait_progress(d.stream, read, write, {})

		switch error {
		case .Pending:
		case nil:
			return .Yield, progressed
		case:
			h2_driver_lost(d, error)
			return .Yield, false
		}
	}

	wake := h2_earlier(deadline, h2_driver_next_deadline(d))

	if wake != {} {
		if error := sleep_until_earlier(d.runtime, wake); error == nil {
			return .Yield, false
		}
	}

	return .Waiting, false
}

// Arms the waits of a closing connection: the Stream's own close (whose linger
// reads out what the peer still sends: a WINDOW_UPDATE for the last DATA, a
// PING, a SETTINGS ACK) and teardown, and the handlers' deadlines. A close
// wait that fails records the transport failure (the Stream is aborted on the
// next pass); a closed Stream settles through stream_teardown, which ends at
// once when it can no longer be waited on.
h2_driver_wait_closing :: proc(d: ^H2_Driver, deadline: Deadline) -> Resume_Result {
	if d.stream_closed && !d.stream_settled && !stream_quiescent(d.stream) {
		#partial switch stream_teardown(d.stream) {
		case .Done:
			d.stream_settled = true
			return .Yield
		case .Yield:
			return .Yield
		}

	} else if !d.stream_closed {
		// stream_close is pending: its wait covers the linger's read and bound.
		error := stream_wait(d.stream, false, false, {})

		switch error {
		case .Pending:
		case nil:
			return .Yield
		case:
			h2_driver_lost(d, error)
			return .Yield
		}
	}

	if deadline != {} {
		if error := sleep_until_earlier(d.runtime, deadline); error == nil {
			return .Yield
		}
	}

	return .Waiting
}

h2_driver_next_deadline :: proc(d: ^H2_Driver) -> Deadline {
	wake := d.settings_deadline
	wake = h2_earlier(wake, d.close_deadline)
	wake = h2_earlier(wake, d.write_deadline)
	wake = h2_earlier(wake, d.frame_deadline)
	wake = h2_earlier(wake, d.output_check)
	if d.close_deadline == {} && !d.hooks.streams(d.hooks.owner) {
		wake = h2_earlier(wake, d.idle_deadline)
	}

	// What the attached steps asked for (h2_tunnel_wake_at).
	for state in h2_driver_tunnel_slots(d) {
		if state != nil && state.step != nil {
			wake = h2_earlier(wake, state.wake_at)
		}
	}

	return wake
}

// Sets a tunnel's wake. A deadline already past marks it for the next pass.
h2_tunnel_wake_set :: proc(state: ^H2_Tunnel_State, deadline: Deadline) {
	if deadline != {} && h2_driver_expired(state.driver, deadline) {
		state.wake_at = {}
		state.dirty = true
		return
	}

	state.wake_at = deadline
}

// When the connection next counts as idle: idle_timeout from now, or none.
h2_driver_idle :: proc(d: ^H2_Driver) -> Deadline {
	if d.idle_timeout <= 0 {
		return {}
	}

	return h2_driver_after(d, d.idle_timeout)
}

// The earlier of two deadlines; zero is none.
h2_earlier :: proc(a, b: Deadline) -> Deadline {
	if a == {} {
		return b
	}

	if b == {} || a.at <= b.at {
		return a
	}

	return b
}

// ---------------------------------------------------------------------------
// Stream input: DATA a stream has taken and not read yet.

// A DATA event of input's stream: its octets wait in the engine until read.
h2_input_push :: proc(input: ^H2_Input, value: http2.Data_Event) {
	input.handle = value.stream
	if value.end_stream {
		input.end = true
	}
}

// The octets the stream holds unread.
h2_input_bytes :: proc(d: ^H2_Driver, input: ^H2_Input) -> int {
	if !d.engine_ready || input.handle == {} {
		return 0
	}

	receive, ok := http2.connection_stream_receive(&d.engine, input.handle)

	return receive.unread if ok else 0
}

// Copies buffered input into buffer, returning credit for what it copied
// (Saba h2_upgrade_read 1114-1167).
h2_input_read :: proc(d: ^H2_Driver, input: ^H2_Input, buffer: []u8) -> int {
	if !d.engine_ready || input.handle == {} {
		return 0
	}

	n, _ := http2.connection_read(&d.engine, input.handle, buffer)

	return n
}

// Drops unread input and returns its connection credit.
h2_input_discard :: proc(d: ^H2_Driver, input: ^H2_Input) {
	if d.engine_ready && input.handle != {} {
		_ = http2.connection_read_drop(&d.engine, input.handle)
	}
}

// ---------------------------------------------------------------------------
// Tunnels (RFC 8441), lifted from Saba's h2_upgrade_* (core/http2.odin:856-1463).

h2_tunnel_create :: proc(
	d: ^H2_Driver,
	handle: http2.Stream_Handle,
	owner: rawptr,
) -> (^H2_Tunnel_State, bool) {
	slot := -1

	for state, i in d.tunnels {
		if state == nil {
			slot = i
			break
		}
	}

	if slot < 0 && len(d.tunnels) < d.tunnels_max {
		// The slots grow from none, up to the configured tunnels.
		slot = len(d.tunnels)
		if !h2_grow(&d.tunnels, min(max(2, 2 * len(d.tunnels)), d.tunnels_max), d.allocator) {
			return nil, false
		}
	}

	if slot < 0 {
		return nil, false
	}

	state, allocation := new(H2_Tunnel_State, d.allocator)

	if allocation != nil {
		return nil, false
	}

	state.driver, state.handle, state.owner = d, handle, owner
	state.view = { d, state, handle }
	state.dirty = true
	d.tunnels[slot] = state
	d.tunnels_high = max(d.tunnels_high, slot + 1)

	return state, true
}

// Frees a tunnel's state and drops its input. The role calls it when its
// stream is released.
h2_tunnel_release :: proc(d: ^H2_Driver, state: ^H2_Tunnel_State) {
	h2_input_discard(d, &state.input)
	for &slot in h2_driver_tunnel_slots(d) {
		if slot == state {
			slot = nil
		}
	}

	for d.tunnels_high > 0 && d.tunnels[d.tunnels_high - 1] == nil {
		d.tunnels_high -= 1
	}

	h2_driver_remember(d, state.handle)
	free(state, d.allocator)
}

// The slots of tunnels that may be in use.
h2_driver_tunnel_slots :: proc(d: ^H2_Driver) -> []^H2_Tunnel_State {
	return d.tunnels[:d.tunnels_high]
}

h2_tunnel_find :: proc(d: ^H2_Driver, handle: http2.Stream_Handle) -> ^H2_Tunnel_State {
	for state in h2_driver_tunnel_slots(d) {
		if state != nil && state.handle == handle {
			return state
		}
	}

	return nil
}

// The live tunnel t names, on its connection's task.
// owner_or_idle for a tunnel's connection task, before h2_tunnel_get looks
// at that connection's tables.
h2_tunnel_owner_or_idle :: proc(t: ^H2_Tunnel, name: string) -> bool {
	if t == nil || t._driver == nil {
		return true
	}

	return owner_or_idle(t._driver.task, name)
}

h2_tunnel_get :: proc(t: ^H2_Tunnel) -> (^H2_Tunnel_State, Error) {
	if t == nil || t._driver == nil || t._state == nil {
		return nil, .Not_Initialized
	}

	d := t._driver

	for state in h2_driver_tunnel_slots(d) {
		if state == t._state && state.handle == t._handle {
			if !is_current_task(d.task) {
				return nil, .Wrong_Task
			}

			return state, {}
		}
	}

	// Released: the stream was freed or its exchange destroyed.
	return nil, .Not_Initialized
}

// True once the server that owns the tunnel is shutting down
// (h2_server_shutdown): a websocket session over it closes with 1001 before
// the drain deadline would reset its stream. False for a client's tunnel.
h2_tunnel_server_draining :: proc(t: ^H2_Tunnel) -> bool {
	state, error := h2_tunnel_get(t)

	if error != nil || state.driver.role != .Server {
		return false
	}

	server := cast(^H2_Server)state.driver.hooks.owner

	return server != nil && server._draining
}

// A tunnel's events (Saba 325-333, 361-392).
h2_tunnel_event :: proc(
	d: ^H2_Driver,
	state: ^H2_Tunnel_State,
	view: http2.Event_View,
) -> H2_Event_Outcome {
	#partial switch value in view.payload {
	case http2.Data_Event:
		if state.closed {
			return .Release
		}

		h2_input_push(&state.input, value)
		return .Taken
	case http2.Stream_End_Event:
		state.input.end = true
	case http2.Reset_Event:
		state.remote_reset, state.closed = true, true
		state.reset_code = u32(value.code)
		h2_input_discard(d, &state.input)
		h2_driver_remember(d, state.handle)
	}

	return .Release
}

// wants: a write asks for the room. A write the send pool, or the streams
// waiting for its chunks, refuse waits its turn among them (H2_Driver_Hooks
// .pool_admit); its readiness changes when its turn comes. A tunnel held back
// by the engine (h2_tunnel_blocked: its own frame still queued, or a send
// window short of its write) has no room either, and does not wait among the
// pool's waiters: the role keeps its turn for when it is free again. The room
// is no more than the send window lets out. h2_driver_tunnels reads every
// tunnel's readiness on each pass, so the credit or the frame's write makes
// it writable, or puts it back among the waiters where its turn was.
h2_tunnel_room :: proc(state: ^H2_Tunnel_State, wants := false) -> int {
	if state.closed { return 0 }
	if state.fin_sent { return 0 }
	if state.reset_sent { return 0 }
	if state.remote_reset { return 0 }
	if state.head_pending { return 0 }

	d := state.driver
	output, ok := http2.connection_stream_output(&d.engine, state.handle)

	if !ok {
		return 0
	}

	blocked := h2_tunnel_blocked(state, output)

	if d.hooks.pool_admit != nil {
		if !d.hooks.pool_admit(d.hooks.owner, state, output.room, wants, blocked) {
			return 0
		}

	} else if blocked || !output.room {
		return 0
	}

	assert(!blocked)
	open := min(output.window, output.connection_window)
	assert(open > 0)
	return int(min(i64(d.limits.frame_payload_bytes), open))
}

// Whether the engine holds the tunnel's next write back, whatever the send
// pool's room: a frame or chunk of its own is still queued (h2_output_room),
// or the open send window, the stream's or the connection's, is short of the
// write (h2_tunnel_window_least).
h2_tunnel_blocked :: proc(state: ^H2_Tunnel_State, output: http2.Stream_Output) -> bool {
	if !h2_output_room(output) {
		return true
	}

	return min(output.window, output.connection_window) < h2_tunnel_window_least(state)
}

// The send window the tunnel's next write waits for, as the engine's rule
// against a data dribble has it (CVE-2019-9511, output_window_short): its
// smallest DATA frame (H2_Limits.data_frame_min_bytes), or the whole of the
// last write asked for (write_need) when that is smaller. A client that keeps
// the window below it gets no octet, rather than a frame per octet of credit.
h2_tunnel_window_least :: proc(state: ^H2_Tunnel_State) -> i64 {
	least := i64(http2.data_frame_min_effective(state.driver.limits))
	assert(least > 0)

	if state.write_need > 0 {
		least = min(least, i64(state.write_need))
	}

	return least
}

h2_tunnel_readiness :: proc(state: ^H2_Tunnel_State) -> H2_Tunnel_Readiness {
	return {
		bytes = h2_input_bytes(state.driver, &state.input),
		end = state.input.end,
		writable = h2_tunnel_room(state) > 0,
		closed = state.closed,
	}
}

// Client only: the response head of a tunnel arrived. A 2xx opens
// it; anything else closes it.
h2_tunnel_head_received :: proc(state: ^H2_Tunnel_State, status: int) {
	state.head_pending = false
	if status < 200 || status > 299 {
		state.closed, state.refused = true, true
	}

	state.dirty = true
}

// ---------------------------------------------------------------------------
// The server role: requests, handlers and responses (Saba 1464-2224).

// One request stream of the server.
H2_Server_Stream :: struct {
	request:                  H2_Request,
	handle:                   http2.Stream_Handle,
	input:                    H2_Input,
	// The request's own copies: pseudo-headers and headers, then trailers.
	storage:                  []u8,
	trailer_storage:          []u8,
	binding:                  Budget_Binding,
	// The response, while the server still uses it.
	exchange:                 ^Exchange_Body,
	// The handler's head is ready, sent or not: response_timeout no longer
	// runs (h2_server_stream_deadline).
	answered:                 bool,
	// Bytes of the exchange's front chunk already sent, and of its whole body.
	offset:                   int,
	sent:                     i64,
	response_trailers:        []http.Header,
	response_trailer_storage: []u8,
	head_sent, final_sent:    bool,
	reset_sent:               bool,
	tunnel:                   ^H2_Tunnel_State,
	// When the stream is reset for not moving: its body, then its response.
	deadline:                 Deadline,
	// The expired deadline h2_server_outputs judged once more on the next
	// pass: if the stream still has it then, its timeout ends it.
	deadline_checked:         Deadline,
	// h2_response_deadline: the handler's deadline replaces the response's
	// timeouts (zero: none), and nothing the stream does moves it.
	deadline_set:             bool,
	deadline_fixed:           Deadline,
	// Answered within a handler's call (h2_server_answer): the deadline is
	// set at the request's next visit, on the clock read after the handlers.
	deadline_pending:         bool,
	// The stream is on the driver's reap list since the request closed
	// (h2_server_close), so its release does not look for it there again;
	// false when the list could not take it, and the release tries again.
	remembered:               bool,
	// The response's chunks and frames the engine held, and the DATA octets
	// it had framed, at the last output pass: fewer held or more framed now
	// means the response moved (response_idle_timeout).
	output_held:              int,
	output_sent:              i64,
	// The minimum-progress rule (body_min_rate): its account
	// (http.Rate_Account), the octets received at its last tick, and when it
	// must be ticked next.
	rate:                     http.Rate_Account,
	rate_received:            i64,
	rate_begun:               bool,
	rate_check:               Deadline,
	// h2_request_body_min_rate: this request's rate; zero takes the
	// server's, a negative one turns the rule off.
	rate_override:            int,
	// h2_response_min_rate: negative exempts the connection's output rule
	// while this request is open.
	response_rate:            int,
	// Call the handler at the next handler pass (h2_server_mark).
	dirty:                    bool,
	// On the server's dirty list, in mark order: h2_server_run_handlers
	// visits only the streams on it. visited is the handler pass that last
	// called the handler.
	queued:                   bool,
	dirty_next:               ^H2_Server_Stream,
	// Its index in the server's _requests.
	slot:                     int,
	visited:                  u64,
	server:                   ^H2_Server,
	// On the server's ready list (h2_server_ready), and its neighbours there.
	ready:                    bool,
	ready_prev, ready_next:   ^H2_Server_Stream,
	// Among the pool waiters (h2_server_pool_park); woken: taken off them for
	// a chunk the pool had free, which it may take ahead of the waiters left.
	// pool_prev and pool_next link it among the waiters, and, while its
	// woken tunnel waits for its turn, on the server's _pool_tunnels.
	pool_wait, pool_woken:    bool,
	pool_prev, pool_next:     ^H2_Server_Stream,
	// Its place in the waiters' order, from when it first parked: a woken
	// waiter refused again keeps it, and so does a waiter that left the pool
	// to wait for credit (pool_kept) until it takes a chunk.
	pool_ticket:              u64,
	pool_kept:                bool,
	// What credit the request waits for before its next DATA frame takes a
	// send pool chunk (h2_server_credit_park), and its neighbours among the
	// connection's credit waiters (_credit_head).
	credit:                   H2_Server_Credit,
	credit_prev, credit_next: ^H2_Server_Stream,
	// The window its next DATA frame waits for, in octets: the engine's
	// smallest frame, or the rest of the chunk when that is smaller.
	credit_least:             i64,
	// Its place in the deadline heap plus one, zero when it has none, and
	// the earliest of deadline and rate_check when it was filed there
	// (h2_server_due_file).
	due_at:                   int,
	due:                      Deadline,
	// The request carries expect: 100-continue and its body has not begun:
	// the first h2_request_read sends a 100 (Continue) head.
	expects_continue:         bool,
	// h2_request_defer's Deferred: each handler pass polls it, and its
	// completion calls the handler again. Ended when the stream is freed.
	deferred:                 Deferred,
	deferred_begun:           bool,
	// Why the request closed, once it did with a reset: the peer's
	// RST_STREAM, a deadline, the connection's end, a refused allocation.
	reason:                   Error,
	// Request body bytes received, against max_request_body_bytes.
	received:                 i64,
	// The body passed max_request_body_bytes: reads return .Capacity, more
	// DATA is released unread, and the server answers 413 itself unless a
	// head was already sent. unhandled: it was declared too large, so the
	// handler never sees the request. answer: the status of the server's own
	// answer then, 413 when zero; 431 for a head past the header list
	// limits, 408 for a body that stalled past body_timeout, 501 for a plain
	// CONNECT.
	oversized, unhandled:     bool,
	answer:                   int,
}

// The send window a request waits for (H2_Server_Stream.credit): its own
// stream's, whose credit the engine's watch reports, or the connection's,
// which the output pass reads while any request waits for it.
H2_Server_Credit :: enum u8 {
	None,
	Stream,
	Connection,
}

// Why a step of a response (h2_server_output) took nothing: it waits for a
// send pool chunk (Pool), or for flow-control credit before it takes one
// (Credit).
H2_Server_Wait :: enum u8 {
	None,
	Pool,
	Credit,
}

// Resolves a configuration: defaults, validity and the limits.
h2_server_config_resolve :: proc(config: H2_Server_Config) -> (H2_Server_Config, H2_Limits, bool) {
	result := config
	limits := config.limits if config.limits != {} else H2_SERVER_DEFAULT_LIMITS

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	if result.ingress_bytes == 0 {
		result.ingress_bytes = H2_DEFAULT_INGRESS
	}

	if result.idle_timeout == 0 {
		result.idle_timeout = H2_DEFAULT_IDLE_TIMEOUT
	}

	if result.settings_timeout == 0 {
		result.settings_timeout = H2_DEFAULT_SETTINGS_TIMEOUT
	}

	if result.body_timeout == 0 {
		result.body_timeout = H2_DEFAULT_BODY_TIMEOUT
	}

	if result.body_min_rate == 0 {
		result.body_min_rate = H2_DEFAULT_BODY_MIN_RATE
	}

	if result.body_rate_grace == 0 {
		result.body_rate_grace = H2_DEFAULT_BODY_RATE_GRACE
	}

	if result.response_min_rate == 0 {
		result.response_min_rate = H2_DEFAULT_BODY_MIN_RATE
	}

	if result.response_rate_grace == 0 {
		result.response_rate_grace = H2_DEFAULT_BODY_RATE_GRACE
	}

	if result.response_timeout == 0 {
		result.response_timeout = H2_DEFAULT_RESPONSE_TIMEOUT
	}

	if result.response_idle_timeout == 0 {
		result.response_idle_timeout = H2_DEFAULT_RESPONSE_IDLE_TIMEOUT
	}

	if result.max_request_body_bytes == 0 {
		result.max_request_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	}

	if result.max_request_body_bytes < 0 { return result, limits, false }
	if result.max_request_body_bytes > http.MAX_BODY_SIZE { return result, limits, false }
	if result.ingress_bytes < http2.FRAME_HEADER_SIZE { return result, limits, false }
	if result.idle_timeout < 0 { return result, limits, false }
	if result.settings_timeout < 0 { return result, limits, false }
	if result.body_timeout < 0 { return result, limits, false }
	if result.body_rate_grace < 0 { return result, limits, false }
	if result.response_rate_grace < 0 { return result, limits, false }
	if result.response_timeout < 0 { return result, limits, false }
	if result.response_idle_timeout < 0 { return result, limits, false }
	if result.max_connection_duration < 0 { return result, limits, false }

	if streams, managed, ok := h2_scope_streams(config.scope, config.connection_limits); !ok {
		return result, limits, false
	} else if managed {
		if streams < u64(limits.streams) {
			limits.streams = int(streams)
		}

		limits.body_chunks = max(8, 2 * limits.streams)
		limits.retained_body_bytes = max(
			64 * mem.Kilobyte,
			2 * limits.streams * limits.frame_payload_bytes,
		)
	}

	if http2.limits_validate(limits) != nil || !h2_limits_send_pool_valid(limits) {
		return result, limits, false
	}

	result.limits = limits

	return result, limits, true
}

h2_server_valid :: proc(s: ^H2_Server) -> bool {
	return s != nil && s._self == s
}

// The request id names, on the connection task.
h2_server_stream :: proc(s: ^H2_Server, id: H2_Stream_Id) -> (^H2_Server_Stream, Error) {
	if !h2_server_valid(s) {
		return nil, .Not_Initialized
	}

	if !is_current_task(s._driver.task) {
		return nil, .Wrong_Task
	}

	if st := h2_server_request(s, id); st != nil {
		return st, {}
	}

	// A stale id: the request was released (its handler returned .Done).
	return nil, .Not_Initialized
}

// The request id names, by its slot in the server, or nil once it was
// released: the slot's request must carry the id's stream handle, so a slot
// given to a later request finds nothing.
h2_server_request :: proc(s: ^H2_Server, id: H2_Stream_Id) -> ^H2_Server_Stream {
	if id._handle.stream_id == 0 || id._slot < 0 || id._slot >= len(s._requests) {
		return nil
	}

	if st := s._requests[id._slot]; st != nil && st.handle == id._handle {
		return st
	}

	return nil
}

// Why a closed request closed: its reason when a reset closed it, .Handle_Closed
// when it ended here.
h2_server_closed :: proc(st: ^H2_Server_Stream) -> Error {
	if st.reason != nil {
		return st.reason
	}

	return .Handle_Closed
}

// The request on the engine stream of handle, by the engine's slot
// (_by_slot), as h2o finds a stream in its hash: an event costs no walk over
// the open requests. nil for a stream no request holds.
h2_server_find :: proc(s: ^H2_Server, handle: http2.Stream_Handle) -> ^H2_Server_Stream {
	if handle.stream_id == 0 {
		return nil
	}

	slot := int(handle.slot)

	if slot >= len(s._by_slot) {
		return nil
	}

	if st := s._by_slot[slot]; st != nil && st.handle == handle {
		return st
	}

	return nil
}

h2_server_has_streams :: proc(owner: rawptr) -> bool {
	s := cast(^H2_Server)owner

	for st in h2_server_slots(s) {
		if st != nil && !st.request.closed {
			return true
		}
	}

	return false
}

// Whether the connection's output rule applies: an open request that is no
// tunnel, did not turn the rule off (h2_response_min_rate) and has frames
// queued for the Stream. Octets still in its exchange, or held by flow
// control for the client's credit, do not count: the Stream is not what holds
// them (response_idle_timeout bounds a stream flow control holds).
h2_server_rated :: proc(owner: rawptr) -> bool {
	s := cast(^H2_Server)owner
	d := &s._driver

	for st in h2_server_slots(s) {
		if st == nil || st.request.closed || st.tunnel != nil || st.response_rate < 0 {
			continue
		}

		if output, ok := http2.connection_stream_output(&d.engine, st.handle);
		   ok && output.frames > 0 {
			return true
		}
	}

	return false
}

// Whether a stream that keeps the output rule has response octets waiting:
// frames queued, octets the engine holds unframed, or octets in its exchange.
h2_server_busy :: proc(owner: rawptr) -> bool {
	s := cast(^H2_Server)owner
	d := &s._driver

	for st in h2_server_slots(s) {
		if st == nil || st.request.closed || st.tunnel != nil || st.response_rate < 0 {
			continue
		}

		if pending, ok := http2.connection_stream_output_pending(&d.engine, st.handle);
		   ok && pending {
			return true
		}

		if x := st.exchange; x != nil {
			if body, have := exchange_body(x); have && len(body) > st.offset {
				return true
			}
		}
	}

	return false
}

h2_server_any_request :: proc(s: ^H2_Server) -> bool {
	for st in h2_server_slots(s) {
		if st != nil {
			return true
		}
	}

	return false
}

h2_server_tunnel_changed :: proc(owner: rawptr, state: ^H2_Tunnel_State) {
	st := cast(^H2_Server_Stream)state.owner
	h2_server_mark(st)
}

// The server's engine events (Saba h2_pump_events 337-402).
h2_server_event :: proc(owner: rawptr, view: http2.Event_View) -> H2_Event_Outcome {
	s := cast(^H2_Server)owner
	d := &s._driver

	#partial switch value in view.payload {
	case http2.Headers_Event:
		switch value.kind {
		case .Request:
			if !h2_server_open(s, value) {
				_ = http2.connection_reset(&d.engine, value.stream, .Refused_Stream)
				h2_driver_remember(d, value.stream)
			}
		case .Trailers:
			if st := h2_server_find(s, value.stream);
			   st != nil && !st.request.closed && value.oversized {
				h2_server_trailers_oversized(s, st)
			} else if st != nil && !st.request.closed && st.request.trailers == nil {
				rejected := budget_rejections(st.request.allocator)

				if !h2_server_trailers(st, value.summary.fields) {
					_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
					refusal: budget.Scope_Error
					st.reason, refusal = allocation_failure_budget(
						st.request.allocator,
						.Out_Of_Memory,
						rejected,
					)
					if refusal != .None {
						d.budget_failure = refusal
					}

					h2_server_close(s, st, true)
					break
				}

				st.input.end = true
				h2_server_mark(st)
			}
		case .Response:
		}
	case http2.Data_Event:
		st := h2_server_find(s, value.stream)

		if st == nil || st.request.closed || st.oversized {
			return .Release
		}

		if st.tunnel == nil && st.received + i64(value.octets) > s._config.max_request_body_bytes {
			h2_server_oversized(s, st)
			return .Release
		}

		h2_input_push(&st.input, value)
		st.received += i64(value.octets)
		h2_server_mark(st)
		// DATA moves the body for body_timeout only while the handler keeps
		// up (nothing of it was unread before): DATA into a request whose
		// handler is not reading is the handler's wait, which its reads end,
		// and a client's trickle into it does not keep it.
		if value.end_stream || h2_input_bytes(d, &st.input) <= int(value.octets) {
			if st.exchange == nil || !st.input.end {
				st.deadline = h2_server_stream_deadline(s, st)
			}
		}

		return .Taken
	case http2.Stream_End_Event:
		if st := h2_server_find(s, value.stream); st != nil && !st.request.closed {
			st.input.end = true
			h2_server_mark(st)
			st.deadline = h2_server_stream_deadline(s, st)
		}
	case http2.Reset_Event:
		// A tunnel's RST_STREAM goes to h2_tunnel_event instead
		// (h2_driver_event_tunnel); h2_server_outputs closes its request.
		if st := h2_server_find(s, value.stream); st != nil {
			if !st.request.closed {
				switch {
				case value.remote:
					st.reason = .Peer_Reset
				case value.code == .Enhance_Your_Calm:
					// The engine dropped a trailer section over the header
					// limits and reset the stream itself: this side's bound.
					st.reason = .Capacity
				case:
					// The engine reset the stream for the client's fault (a
					// malformed trailer section, DATA past content-length,
					// ...): invalid peer data, not the client's reset.
					st.reason = protocol_failed()
				}
			}

			h2_server_close(s, st, true)
		}

		h2_driver_remember(d, value.stream)
	case http2.Goaway_Event:
		if !d.peer_gone && value.code != .No_Error {
			d.peer_gone, d.peer_goaway = true, true
		}

		d.goaway_code = u32(value.code)
		h2_driver_shutdown(d)
	case http2.Terminal_Event:
		d.failed = true
		d.engine_error = value.error
		h2_driver_record(d, h2_terminal_error(value.error))
	case http2.Not_Processed_Event:
		h2_driver_remember(d, value.stream)
	}

	return .Release
}

// Admits a new request (Saba h2_request_open 1525-1602 and h2_request_decode
// 2080-2224, without the policy that stays in Saba). False refuses it.
h2_server_open :: proc(s: ^H2_Server, event: http2.Headers_Event) -> bool {
	d := &s._driver
	// A shutdown does not refuse: the engine publishes only the streams at
	// or below the last GOAWAY's ID, and with the barrier that is a request
	// the client sent before it saw the first GOAWAY (RFC 9113 section 6.8).
	if d.closing || d.failed {
		return false
	}

	slot := h2_server_free_slot(s)

	if slot < 0 && len(s._requests) < s._requests_max {
		// The slots grow, up to two per stream the connection allows.
		slot = len(s._requests)
		if !h2_grow(&s._requests, min(2 * len(s._requests), s._requests_max), s._config.allocator) {
			return false
		}
	}

	if slot < 0 {
		return false
	}

	st := h2_server_stream_new(s)

	if st == nil {
		return false
	}

	// An oversized head has no fields: the request is copied empty.
	summary := event.summary if !event.oversized else {}

	if !h2_server_resources(s, st) || !h2_server_copy_request(st, summary) {
		h2_server_free_stream(s, st)
		return false
	}

	st.server = s
	st.handle = event.stream
	st.request.id = { _handle = event.stream, _slot = slot }
	st.request.content_length = -1
	if length, present := summary.content_length.?; present && length <= u64(max(i64)) {
		st.request.content_length = i64(length)
	}

	st.input.end = event.end_stream
	st.expects_continue =
		!s._config.no_continue &&
			!event.end_stream &&
			st.request.protocol == "" &&
			h2_expects_continue(st.request.headers)
	h2_server_mark(st)
	st.deadline = h2_server_stream_deadline(s, st)
	if event.oversized {
		// The head passed limits.header_list_bytes or limits.header_fields
		// and was dropped (RFC 9113 section 10.5.1): answered 431 by
		// h2_server_output, as Go does; the handler never sees it.
		st.unhandled, st.answer = true, 431
		h2_server_oversized(s, st)
	} else if st.request.method == "CONNECT" && st.request.protocol == "" {
		// A plain CONNECT asks for a TCP tunnel to its :authority (RFC 9113
		// section 8.5), which no handler of this library can open
		// (h2_tunnel_accept takes an extended CONNECT only): answered 501
		// (Not Implemented) by h2_server_output, as the HTTP/1.1 and HTTP/3
		// servers answer it; the handler never sees it.
		st.unhandled, st.answer = true, 501
		h2_server_oversized(s, st)
	} else if st.request.content_length > s._config.max_request_body_bytes &&
	          st.request.protocol == "" {
		// Answered 413 by h2_server_output; the handler never sees it.
		st.unhandled = true
		h2_server_oversized(s, st)
	}

	st.slot = slot
	s._requests[slot] = st
	s._high = max(s._high, slot + 1)
	s._slot_from = slot + 1
	h2_server_slot_set(s, st)

	intrinsics.atomic_add_explicit(&s._stats.streams_total, 1, .Relaxed)

	return true
}

// The first free slot of _requests, or -1 when every slot is in use. Every
// slot below _slot_from is in use, so the search starts there: a connection
// that keeps a hundred requests open looks at the slots around the last one
// freed, not at all of them, as h2o finds a stream in its hash.
h2_server_free_slot :: proc(s: ^H2_Server) -> int {
	assert(s._slot_from >= 0)

	for i in s._slot_from ..< len(s._requests) {
		if s._requests[i] == nil {
			return i
		}
	}

	return -1
}

// The request's scope and allocator: a child scope with request_limits, or
// the connection's, and an allocator charged to it.
h2_server_resources :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> bool {
	st.request.allocator = s._config.allocator
	scope := s._driver.scope

	if !budget.managed(scope) {
		return true
	}

	if limits := s._config.request_limits; limits != {} {
		child, error := budget.create_child(scope, limits)

		if error != .None {
			return false
		}

		st.request.scope = child
	} else {
		retained, error := budget.retain_scope(scope)

		if error != .None {
			return false
		}

		st.request.scope = retained
	}

	binding, error := budget.create(st.request.scope, { backing = s._config.allocator })

	if error != nil {
		return false
	}

	st.binding = binding
	st.request.allocator = budget.allocator(binding)

	return true
}

// A request field section that asks for 100 (Continue): an expect field whose
// value is 100-continue, without case (RFC 9110 section 10.1.1).
h2_expects_continue :: proc(headers: []http.Header) -> bool {
	for header in headers {
		if header.name == "expect" && http.ascii_equal_fold(header.value, "100-continue") {
			return true
		}
	}

	return false
}

// Sends the 100 (Continue) head a request with expect: 100-continue waits
// for, at the handler's first body read. A response already committed, or
// body octets that already came, make it moot (RFC 9110 section 10.1.1).
// .Pending: the engine cannot take the head right now; the handler runs again
// shortly.
h2_server_continue :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> Error {
	d := &s._driver

	if st.exchange != nil || st.head_sent || st.input.end || h2_input_bytes(d, &st.input) > 0 {
		st.expects_continue = false
		return nil
	}

	defer h2_driver_response_fields_settle(d)
	fields, ok := h2_driver_response_fields(d, 100, nil, -1, false)

	if !ok {
		st.expects_continue = false
		return nil
	}

	sent := http2.connection_send_headers(&d.engine, st.handle, fields, false)

	if sent == http2.HTTP2_Error.Limit_Exceeded {
		h2_server_mark(st)
		return .Pending
	}

	st.expects_continue = false
	if sent != nil {
		return h2_engine_error(sent)
	}

	return nil
}

// The cookie fields of a request's field section, and the octets of their
// values joined with "; ". HPACK and QPACK let a client split one cookie
// field into a field per crumb; RFC 9113 section 8.2.3 and RFC 9114 section
// 4.2.1 have the server join them again before a generic application sees
// the request. Names are lowercase on both, so the match is exact. An empty
// crumb is no cookie-pair (RFC 6265 section 4.2.1): it is skipped, as Envoy
// does, so "a=1" and "" join to "a=1", and a request whose crumbs are all
// empty has no cookie field (count 0). HTTP/2 and HTTP/3 share this.
request_cookies_size :: proc(fields: []$T) -> (count, joined: int) {
	for field in fields {
		if field.name == "cookie" && len(field.value) > 0 {
			if count > 0 {
				joined += 2
			}

			joined += len(field.value)
			count += 1
		}
	}

	return
}

// Writes the values of the cookie fields into storage at at^, in field order
// and joined with "; " (request_cookies_size has their length), and returns
// them as one value.
request_cookies_join :: proc(storage: []u8, at: ^int, fields: []$T) -> string {
	start := at^
	first := true

	for field in fields {
		if field.name != "cookie" || len(field.value) == 0 {
			continue
		}

		if !first {
			at^ += copy(storage[at^:], "; ")
		}

		first = false
		at^ += copy(storage[at^:], field.value)
	}

	return string(storage[start:at^])
}

// Copies the pseudo-headers and regular fields of a request into one block,
// in one pass over the fields: validation counted what the copy needs
// (Header_Summary.regular_fields and the rest). Its cookie fields become one,
// at the place of the first (RFC 9113 section 8.2.3). A request without
// :authority that carries Host, as a translated request may (RFC 9113 section
// 8.3.1), takes its authority from Host, which the engine has already
// validated as one: request_authority then gives what HTTP/1.1 gives for the
// same request.
h2_server_copy_request :: proc(st: ^H2_Server_Stream, summary: http2.Header_Summary) -> bool {
	authority := summary.authority

	if len(authority) == 0 {
		for field in summary.fields {
			if field.name == "host" {
				authority = field.value
				break
			}
		}
	}

	// A summary validation did not fill (a host's own) is counted here: its
	// counts are not trusted to size the copy.
	regular_fields, regular_bytes := int(summary.regular_fields), int(summary.regular_bytes)
	cookies, cookie_bytes := int(summary.cookies), int(summary.cookie_bytes)

	if !summary.counted {
		regular_fields, regular_bytes = h2_request_regular_size(summary.fields)
		cookies, cookie_bytes = request_cookies_size(summary.fields)
	}

	count, bytes := regular_fields, regular_bytes

	if cookies > 0 {
		count += 1
		bytes += len("cookie") + cookie_bytes
	}

	pseudo := [5]string{
		summary.method,
		summary.scheme,
		authority,
		summary.path,
		summary.protocol,
	}

	for value in pseudo {
		bytes += len(value)
	}

	allocator := st.request.allocator
	storage, failed := make([]u8, bytes, allocator)

	if failed != nil {
		return false
	}

	headers, failure := make([]http.Header, count, allocator)

	if failure != nil {
		delete(storage, allocator)
		return false
	}

	st.storage = storage
	at := 0
	clone :: proc(storage: []u8, at: ^int, value: string) -> string {
		start := at^
		at^ += copy(storage[start:], value)
		return string(storage[start:at^])
	}

	copies: [5]string
	for value, i in pseudo {
		copies[i] = clone(storage, &at, value)
	}

	index := 0
	cookie := false
	// Counts that do not match the fields (a host's summary marked counted)
	// are refused, never written past or cut short.
	refused := false

	for field, i in summary.fields {
		if len(field.name) == 0 || field.name[0] == ':' {
			continue
		}

		token: u8

		if len(summary.tokens) == len(summary.fields) {
			token = summary.tokens[i]
		} else {
			token = http2.headers_name_token(field.name)
		}

		if token == http2.HEADERS_TOKEN_COOKIE {
			if cookie || cookies == 0 {
				continue
			}

			if index == count || len("cookie") + cookie_bytes > bytes - at {
				refused = true
				break
			}

			cookie = true
			name := clone(storage, &at, field.name)
			joined := request_cookies_join(storage, &at, summary.fields)

			if len(joined) != cookie_bytes {
				refused = true
				break
			}

			headers[index] = { name, joined }
			index += 1
			continue
		}

		if index == count || len(field.name) + len(field.value) > bytes - at {
			refused = true
			break
		}

		name := clone(storage, &at, field.name)
		value := clone(storage, &at, field.value)
		headers[index] = { name, value }
		index += 1
	}

	if refused || index != count || at != bytes {
		st.storage = nil
		delete(headers, allocator)
		delete(storage, allocator)
		return false
	}

	st.request.method, st.request.scheme, st.request.authority = copies[0], copies[1], copies[2]
	st.request.path, st.request.protocol = copies[3], copies[4]
	st.request.headers = headers

	return true
}

// The regular fields of a request that are no cookie, and their name and
// value octets: what validation counts (Header_Summary.regular_fields), for a
// summary it did not fill.
h2_request_regular_size :: proc(fields: []hpack.Field) -> (count, bytes: int) {
	for field in fields {
		if len(field.name) == 0 || field.name[0] == ':' || field.name == "cookie" {
			continue
		}

		count += 1
		bytes += len(field.name) + len(field.value)
	}

	return
}

// Copies the request's trailers (Saba h2_request_trailers 1723-1746).
h2_server_trailers :: proc(st: ^H2_Server_Stream, fields: []hpack.Field) -> bool {
	count, bytes := 0, 0

	for field in fields {
		if len(field.name) > 0 && field.name[0] != ':' {
			count += 1
			bytes += len(field.name) + len(field.value)
		}
	}

	if count == 0 {
		return true
	}

	allocator := st.request.allocator
	storage, failed := make([]u8, bytes, allocator)

	if failed != nil {
		return false
	}

	headers, failure := make([]http.Header, count, allocator)

	if failure != nil {
		delete(storage, allocator)
		return false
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

	st.request.trailers, st.trailer_storage = headers, storage

	return true
}

// A copy of headers in one block from allocator.
h2_headers_clone :: proc(
	headers: []http.Header,
	allocator: mem.Allocator,
) -> ([]http.Header, []u8, bool) {
	if len(headers) == 0 {
		return nil, nil, true
	}

	bytes := 0

	for header in headers {
		bytes += len(header.name) + len(header.value)
	}

	storage, failed := make([]u8, bytes, allocator)

	if failed != nil {
		return nil, nil, false
	}

	result, failure := make([]http.Header, len(headers), allocator)

	if failure != nil {
		delete(storage, allocator)
		return nil, nil, false
	}

	at := 0

	for header, i in headers {
		name_at := at
		at += copy(storage[at:], header.name)
		value_at := at
		at += copy(storage[at:], header.value)
		result[i] = { string(storage[name_at:value_at]), string(storage[value_at:at]) }
	}

	return result, storage, true
}

h2_headers_free :: proc(headers: ^[]http.Header, storage: ^[]u8, allocator: mem.Allocator) {
	if headers^ != nil {
		delete(headers^, allocator)
	}

	if storage^ != nil {
		delete(storage^, allocator)
	}

	headers^, storage^ = nil, nil
}

// When the stream is next reset for not moving: the body timeout while the
// request body is open and the handler has not answered; then the response
// timeout until the handler answered (its head is ready), and the response
// idle timeout from now once it did. A deadline the handler set
// (h2_response_deadline) replaces the last two. Tunnels and closed streams
// have none.
h2_server_stream_deadline :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> Deadline {
	if st.request.closed || st.tunnel != nil {
		return {}
	}

	d := &s._driver

	if !st.input.end && st.exchange == nil && !st.head_sent {
		return h2_driver_after(d, s._config.body_timeout)
	}

	if st.deadline_set {
		return st.deadline_fixed
	}

	if st.head_sent || st.answered {
		return h2_driver_after(d, s._config.response_idle_timeout)
	}

	return h2_driver_after(d, s._config.response_timeout)
}

// Marks a request closed: the handler runs once more and returns .Done. The
// server stops using its exchange and drops its unread body.
h2_server_close :: proc(s: ^H2_Server, st: ^H2_Server_Stream, reset: bool) {
	if st.request.closed {
		return
	}

	d := &s._driver
	st.request.closed, st.request.reset = true, reset
	h2_server_mark(st)
	h2_server_unschedule(s, st)
	h2_server_unanswer(st)
	st.deadline = {}
	h2_input_discard(d, &st.input)
	if state := st.tunnel; state != nil && !state.closed {
		state.closed = true
		if reset && !state.remote_reset {
			// Reset here (a deadline, an abandoned handler, the connection
			// ending, a cancel): the tunnel reads .Handle_Closed. A peer's
			// RST_STREAM sets remote_reset before it closes the request.
			state.reset_sent = true
		}

		h2_input_discard(d, &state.input)
	}

	st.remembered = h2_driver_remember(d, st.handle)
	d.idle_deadline = h2_driver_idle(d)
}

// A tunnel the peer reset (h2_tunnel_event saw its RST_STREAM): the request
// it belongs to fails with .Peer_Reset, as a request does.
h2_server_tunnel_reason :: proc(st: ^H2_Server_Stream) {
	if t := st.tunnel; t != nil && t.remote_reset && st.reason == nil {
		st.reason = .Peer_Reset
	}
}

// Closes every open request with a reset: the connection ended.
h2_server_close_all :: proc(s: ^H2_Server, fallback: Error = .Handle_Closed) {
	for st in h2_server_slots(s) {
		if st != nil && !st.request.closed {
			if t := st.tunnel; t != nil && t.closed && !t.remote_reset && !t.reset_sent {
				// The tunnel ended both ways in this pass, before
				// h2_server_outputs saw it: a clean close, not a reset.
				h2_server_close(s, st, false)
				continue
			}

			h2_server_tunnel_reason(st)
			if s._driver.engine_ready && !s._driver.aborted {
				_ = http2.connection_reset(&s._driver.engine, st.handle, .Cancel)
			}

			// The connection ended under the request: its Error says why.
			if st.reason == nil {
				st.reason = s._driver.error if s._driver.error != nil else fallback
			}

			h2_server_close(s, st, true)
		}
	}
}

// The slots of _requests that may be in use.
h2_server_slots :: proc(s: ^H2_Server) -> []^H2_Server_Stream {
	return s._requests[:s._high]
}

// Frees a request's resources and its slot (Saba h2_request_release
// 1497-1524). The handler is not called again.
h2_server_release :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	assert(s._requests[st.slot] == st)
	s._requests[st.slot] = nil
	s._slot_from = min(s._slot_from, st.slot)

	for s._high > 0 && s._requests[s._high - 1] == nil {
		s._high -= 1
	}

	// A request closed before it was released was remembered then: its
	// stream is on the reap list still, or reaped already.
	if !st.remembered {
		h2_driver_remember(&s._driver, st.handle)
	}

	h2_server_free_stream(s, st)
}

h2_server_free_stream :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	d := &s._driver
	h2_server_unschedule(s, st)
	if slot := int(st.handle.slot); slot < len(s._by_slot) && s._by_slot[slot] == st {
		s._by_slot[slot] = nil
	}

	if st.rate_begun {
		s._rated -= 1
	}

	if st.deferred_begun {
		deferred_destroy(&st.deferred)
		st.deferred_begun = false
		s._deferred -= 1
	}

	h2_input_discard(d, &st.input)
	if st.tunnel != nil {
		h2_tunnel_release(d, st.tunnel)
		st.tunnel = nil
	}

	allocator := st.request.allocator

	if allocator.procedure != nil {
		h2_headers_free(&st.request.headers, &st.storage, allocator)
		h2_headers_free(&st.request.trailers, &st.trailer_storage, allocator)
		h2_headers_free(&st.response_trailers, &st.response_trailer_storage, allocator)
	}

	budget.binding_release(&st.binding)
	if budget.managed(st.request.scope) {
		budget.release_scope(&st.request.scope)
	}

	if s._spares < len(s._spare) {
		s._spare[s._spares] = st
		s._spares += 1
		return
	}

	free(st, d.allocator)
}

// Frees the request records the connection kept for its next requests.
h2_server_free_spares :: proc(s: ^H2_Server) {
	for &st in s._spare[:s._spares] {
		free(st, s._driver.allocator)
		st = nil
	}

	s._spares = 0
}

// A zero request record: a spare one when the connection kept any, else a new
// one. nil when the allocator refused it.
h2_server_stream_new :: proc(s: ^H2_Server) -> ^H2_Server_Stream {
	if s._spares > 0 {
		s._spares -= 1
		st := s._spare[s._spares]
		s._spare[s._spares] = nil
		st^ = {}
		return st
	}

	st, allocation := new(H2_Server_Stream, s._driver.allocator)

	if allocation != nil {
		return nil
	}

	return st
}

// Asks for the stream's handler at the next handler pass, and for its visit
// at the next output pass: what changed (an event, a close, the server's own
// answer) may be output to frame or a moved deadline.
h2_server_mark :: proc(st: ^H2_Server_Stream) {
	h2_server_ready(st)
	h2_server_wake(st)
}

// Asks for the stream's handler at the next handler pass: the stream joins
// the end of the server's dirty list unless it waits there already. The
// output pass visits it after the handler ran if the handler gave it
// something to send (h2_server_run_handlers).
h2_server_wake :: proc(st: ^H2_Server_Stream) {
	st.dirty = true

	if st.queued {
		return
	}

	s := st.server
	st.queued = true
	st.dirty_next = nil

	if s._dirty_tail == nil {
		s._dirty_head = st
	} else {
		s._dirty_tail.dirty_next = st
	}

	s._dirty_tail = st
}

// Takes the first stream off the dirty list; nil when it is empty.
h2_server_unmark :: proc(s: ^H2_Server) -> ^H2_Server_Stream {
	st := s._dirty_head

	if st == nil {
		return nil
	}

	s._dirty_head = st.dirty_next

	if s._dirty_head == nil {
		s._dirty_tail = nil
	}

	st.queued, st.dirty_next = false, nil
	return st
}

// Calls the handlers of requests that changed, in the order they changed
// (the dirty list), each at most once a pass: a stream marked again after its
// handler ran in this pass waits for the next one, as one that kept yielding
// does. A pass costs the streams that changed, not every stream open.
h2_server_run_handlers :: proc(s: ^H2_Server) -> bool {
	progress := false

	if s._high == 0 {
		return false
	}

	// The handlers' time is the server's, never the client's: the rate
	// accounts are ticked up to their start and skip what they take, on a
	// clock read after them when one ran.
	h2_server_rate_accounts(s, false)
	defer {
		if progress {
			h2_driver_forget_clock(&s._driver)
		}

		h2_server_rate_accounts(s, true)
	}

	if s._deferred > 0 {
		for st in h2_server_slots(s) {
			if st != nil && st.deferred_begun && deferred_poll(&st.deferred) {
				h2_server_mark(st)
			}
		}
	}

	s._passes += 1
	pass := s._passes
	// Streams whose handler already ran in this pass, for the next one.
	later_head, later_tail: ^H2_Server_Stream

	for st := h2_server_unmark(s); st != nil; st = h2_server_unmark(s) {
		if st.visited == pass {
			if later_tail == nil {
				later_head = st
			} else {
				later_tail.dirty_next = st
			}

			later_tail = st
			st.queued = true
			continue
		}

		if st.unhandled {
			if st.request.closed {
				h2_server_release(s, st)
				progress = true
			}

			continue
		}

		if !st.dirty {
			continue
		}

		st.dirty = false
		st.visited = pass
		progress = true
		if st.request.closed {
			h2_server_tunnel_closed_step(s, st)
		}

		released := false

		for call in 0 ..< H2_HANDLER_YIELDS {
			// A deadline the handler sets (a read's, a response's) counts
			// from its call, never from the pass's start: the handlers
			// before it may have taken any time.
			h2_driver_forget_clock(&s._driver)

			s._handling = true
			result := s._handler(s, &st.request, s._user)
			s._handling = false

			if result == .Done {
				if !st.request.closed {
					// Abandoned before the stream ended. The handler may have
					// destroyed and freed its exchange (the facade does): the
					// server forgets it without touching it. A destroyed
					// exchange keeps no notify (exchange_destroy).
					st.exchange = nil
					if s._driver.engine_ready {
						_ = http2.connection_reset(&s._driver.engine, st.handle, .Cancel)
					}

					h2_server_close(s, st, true)
				}

				// h2_server_close marked it again: it leaves the list first.
				h2_server_dirty_remove(s, st)
				h2_server_release(s, st)
				released = true
				break
			}

			if result == .Waiting {
				break
			}

			if call == H2_HANDLER_YIELDS - 1 {
				h2_server_wake(st)
				s._driver.yield = true
			}
		}

		// An answer or a chunk the handler gave its exchange, or a body
		// rate it turned on, the next output pass sees. The handler API
		// that moves a deadline earlier or answers puts the stream on the
		// list itself (h2_respond, h2_response_deadline).
		if !released && (h2_server_exchange_ready(st) || h2_server_body_rated(s, st)) {
			h2_server_ready(st)
		}
	}

	if later_head != nil {
		later_tail.dirty_next = s._dirty_head
		s._dirty_head = later_head

		if s._dirty_tail == nil {
			s._dirty_tail = later_tail
		}
	}

	return progress
}

// Takes st off the dirty list wherever it is on it.
h2_server_dirty_remove :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	if !st.queued {
		return
	}

	prior: ^H2_Server_Stream

	for at := s._dirty_head; at != nil; at = at.dirty_next {
		if at == st {
			if prior == nil {
				s._dirty_head = at.dirty_next
			} else {
				prior.dirty_next = at.dirty_next
			}

			if s._dirty_tail == at {
				s._dirty_tail = prior
			}

			break
		}

		prior = at
	}

	st.queued, st.dirty_next = false, nil
}

// A request closed under a tunnel whose step had not seen the close (a reset,
// the connection ending): the step runs once more before the handler sees
// request.closed, as h2_tunnel_attach says, and is detached. A websocket
// session reads the end there and reports its close (a clean one when both
// Close frames were exchanged) before its handler destroys it.
h2_server_tunnel_closed_step :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	state := st.tunnel

	if state == nil || state.step == nil {
		return
	}

	for _ in 0 ..< H2_HANDLER_YIELDS {
		if state.step(&state.view, state.step_user) != .Yield {
			break
		}
	}

	state.step, state.step_user = nil, nil
	state.wake_at = {}
}

// Moves each answered request's response into the engine, one frame per
// stream at a time (Saba h2_request_output 1866-2023), and retires streams
// whose deadline passed or whose response completed.
//
// The pass visits the requests on the ready list, in its order, and no
// other: a request off it has nothing to frame and no deadline due
// (h2_server_ready_check). Entries of the deadline heap that came due and
// the tunnels that closed join it first; an exchange a producer fed joined it
// when it was fed (h2_server_exchange_moved).
//
// A request whose next DATA frame, or a tunnel whose write, needs a send pool
// chunk the pool has none of joins the pool waiters, one queue ordered by
// the ticket each takes when it first waits (h2_server_pool_park); a request
// leaves the list. The pass wakes as many waiters as the pool has chunks
// free, less those woken that have not had their turn, first refused first:
// a request to the head of the ready list, a tunnel to its turn in the pass's
// tunnel step, which it gives up at the next pass if it took no chunk. While
// any waits or is woken, a request or tunnel not woken queues behind them
// (h2_server_pool_barrier). A waiter costs no visit until a chunk is free for
// it, however long the pool stays full.
//
// A request whose send window, its stream's or the connection's, is short of
// its next DATA frame takes no chunk: it waits for credit
// (h2_server_credit_park), off the ready list and the pool waiters, and the
// credit brings it back (the engine's watch for its stream's, the pass's
// h2_server_credit_wake for the connection's), keeping its ticket.
h2_server_outputs :: proc(s: ^H2_Server) -> bool {
	if s._high == 0 {
		return false
	}

	h2_server_due_take(s)
	h2_server_tunnels_poll(s)
	progress := h2_server_credit_wake(s)
	h2_server_pool_wake(s, true)
	// The streams on the list as the pass begins, each once: a stream that
	// joins it during the pass, or stays on it, waits for the next pass.
	count := s._ready_count

	for _ in 0 ..< count {
		st := h2_server_ready_take(s)

		if st == nil {
			break
		}

		if h2_server_visit(s, st) {
			progress = true
		}

		// A woken request had this visit to take its chunk. A woken
		// tunnel's turn is the tunnel step's.
		if st.tunnel == nil {
			h2_server_pool_unwake(s, st)
		}

		if !st.ready && !st.request.closed {
			h2_server_due_file(s, st)
		}
	}

	// Chunks a woken waiter did not take (it closed, or needed none after
	// all) go to the next waiters, on the next pass.
	if h2_server_pool_wake(s, false) {
		progress = true
	}

	when ODIN_TEST {
		h2_server_ready_check(s)
	}

	return progress
}

// One request's turn in the output pass: its tunnel's end, the answer seen,
// its deadlines judged, then up to H2_OUTPUT_STEPS steps of its response.
// True on progress. A stream with more to do at once (an expired deadline to
// judge again, steps left, a body whose rate is measured) stays on the ready
// list; one whose next step needs a send pool chunk the pool has none of
// waits among the pool waiters.
h2_server_visit :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> bool {
	assert(!st.ready)
	d := &s._driver
	s._visits += 1

	if st.request.closed {
		return false
	}

	// The credit it waited for came, or something else brought it here: its
	// steps below find whether it still waits.
	h2_server_credit_leave(s, st)

	if st.tunnel != nil {
		if !st.tunnel.closed {
			return false
		}

		h2_server_tunnel_reason(st)
		h2_server_close(s, st, st.tunnel.remote_reset || st.tunnel.reset_sent)
		return true
	}

	progress := false

	if !st.answered && !st.head_sent && st.exchange != nil {
		if _, have := exchange_head(st.exchange); have {
			// The handler answered: what is left of the wait for the
			// head is the server's (its output and send pool serve the
			// streams in turn), bounded by response_idle_timeout as the
			// rest of the response is, not the handler's
			// response_timeout.
			st.answered = true
			st.deadline_pending = false
			st.deadline = h2_server_stream_deadline(s, st)
		}
	}

	if st.deadline_pending {
		st.deadline_pending = false
		st.deadline = h2_server_stream_deadline(s, st)
	}

	output, read := h2_server_output_moved(s, st)
	fixed := st.deadline_set && st.deadline == st.deadline_fixed
	rechecked := false

	if st.deadline != {} &&
	   st.deadline != st.deadline_checked &&
	   !fixed &&
	   h2_driver_expired(d, st.deadline) {
		// Input before timers, as nginx orders them: a deadline that
		// passed while the task was not running, when the client's
		// credit or body may already have come, is judged once more on
		// the next pass, after this one read that input and wrote what
		// the credit let out (h2_driver_write), which restarts the timer.
		// On the next pass, not on a clock a little on: a task the host
		// held between the two would be judged at once, before its write.
		// Once only: a stream that did not move by then is reset, so
		// input of the connection's other frames does not keep it. A
		// deadline the handler fixed (h2_response_deadline) is not
		// checked again: nothing the stream does moves it, and each
		// frame queued sets it back, which would re-grant it on every
		// pass that queues one. The stream stays on the ready list for
		// that next pass.
		st.deadline_checked = st.deadline
		rechecked = true
		progress = true
		h2_server_ready(st)
	}

	if !rechecked &&
	   st.deadline != {} &&
	   h2_driver_expired(d, st.deadline) &&
	   !st.input.end &&
	   st.exchange == nil &&
	   !st.head_sent &&
	   !st.oversized {
		// body_timeout: the body stalled and nothing was answered yet.
		// RFC 9110 section 15.5.9: 408, as Envoy and Cowboy answer, with
		// END_STREAM and then a reset with NO_ERROR while the client
		// still sends (h2_server_output); the handler reads
		// .Deadline_Exceeded.
		st.answer = 408
		h2_server_oversized(s, st)
		st.reason = .Deadline_Exceeded
		st.deadline = h2_server_stream_deadline(s, st)
		progress = true
	}

	if !rechecked && st.deadline != {} && h2_driver_expired(d, st.deadline) ||
	   !h2_server_body_rate(s, st) {
		_ = http2.connection_reset(&d.engine, st.handle, .Cancel)
		st.reason = .Deadline_Exceeded
		h2_server_close(s, st, true)
		return true
	}

	if h2_server_body_rated(s, st) {
		// The body's rate is ticked on every pass, as the client's room
		// to send it (the connection's window, which other streams'
		// reads and DATA move) stands then.
		h2_server_ready(st)
	}

	// A response's steps (its head, a DATA frame, its end) follow one
	// another in the pass while the stream has room, so a small response
	// goes out whole in one write.
	// The output the move check read is the first step's: judging the
	// deadlines queued nothing (a reset ended the visit above).
	known := &output if read else nil

	for step in 0 ..< H2_OUTPUT_STEPS {
		wait := H2_Server_Wait.None
		stepped := h2_server_output(s, st, &wait, known)
		known = nil

		if stepped {
			progress = true
		}

		switch wait {
		case .None:
		case .Pool:
			h2_server_pool_park(s, st)
		case .Credit:
			h2_server_credit_park(s, st)
		}

		// A response just ended has its last frame or chunk queued: no
		// step of it is due before the engine moves that.
		if !stepped || wait != .None || st.request.closed || st.final_sent {
			break
		}

		if step == H2_OUTPUT_STEPS - 1 {
			// Steps may be left: the next pass takes them.
			h2_server_ready(st)
		}
	}

	return progress
}

// Whether the request body's minimum rate is measured
// (h2_server_body_rate): the rule is on for it and the body is open.
h2_server_body_rated :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> bool {
	rate := s._config.body_min_rate if st.rate_override == 0 else st.rate_override

	return rate >= 0 && !st.input.end && st.tunnel == nil && !st.oversized
}

// Whether the request's exchange has what h2_server_output acts on: the
// head while none was sent, a body chunk, its end, or its cancellation or
// failure.
h2_server_exchange_ready :: proc(st: ^H2_Server_Stream) -> bool {
	x := st.exchange

	if x == nil {
		return false
	}

	if x.state != .Producing && x.state != .Finishing {
		return true
	}

	if !st.head_sent {
		_, have := exchange_head(x)

		return have
	}

	if _, have := exchange_body(x); have {
		return true
	}

	return x.state == .Finishing
}

// Puts st at the end of the ready list, unless it is closed or on the list
// already. Its deadline heap entry stays, as h2o leaves a timer linked: the
// visit files it again where it belongs (h2_server_due_file), and one that
// comes due first only ends there (h2_server_due_take), so marking a stream
// costs no sift of the heap.
h2_server_ready :: proc(st: ^H2_Server_Stream) {
	if st.request.closed || st.ready {
		return
	}

	s := st.server
	st.ready = true
	st.ready_prev, st.ready_next = s._ready_tail, nil

	if s._ready_tail == nil {
		s._ready_head = st
	} else {
		s._ready_tail.ready_next = st
	}

	s._ready_tail = st
	s._ready_count += 1
}

// Takes st off the ready list wherever it is on it.
h2_server_unready :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	if !st.ready {
		return
	}

	assert(s._ready_count > 0)

	if st.ready_prev == nil {
		s._ready_head = st.ready_next
	} else {
		st.ready_prev.ready_next = st.ready_next
	}

	if st.ready_next == nil {
		s._ready_tail = st.ready_prev
	} else {
		st.ready_next.ready_prev = st.ready_prev
	}

	st.ready, st.ready_prev, st.ready_next = false, nil, nil
	s._ready_count -= 1
}

// Takes the first stream off the ready list; nil when it is empty.
h2_server_ready_take :: proc(s: ^H2_Server) -> ^H2_Server_Stream {
	st := s._ready_head

	if st != nil {
		h2_server_unready(s, st)
	}

	return st
}

// Takes st out of the schedule: off the ready list and the deadline heap.
// A closed or freed request has no output to frame.
h2_server_unschedule :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	h2_server_unready(s, st)
	h2_server_due_remove(s, st)
	h2_server_pool_leave(s, st)
	h2_server_pool_unwake(s, st)
	h2_server_credit_leave(s, st)
}

// Puts st among the pool waiters: its next DATA frame, or its tunnel's next
// write, needs a send pool chunk the pool has none of, or that the waiters
// before it come first for. A new waiter takes the next ticket and goes
// last; a woken waiter refused again, or one that left the waiters to wait
// for credit (pool_kept), goes back where its ticket puts it, ahead of every
// later waiter, so the woken that are refused again keep their order, and a
// credit wait does not send a waiter to the back. One already waiting keeps
// its place (an event put it on the ready list, and its visit found it still
// waiting). The visit that parks it does not put it on the ready list for its
// output; something else in the visit may (a deadline judged once more, a
// measured body), and it stays there for that.
h2_server_pool_park :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	assert(!st.request.closed)
	assert(st.credit == .None)
	kept := st.pool_woken || st.pool_kept
	h2_server_pool_unwake(s, st)

	if st.pool_wait {
		assert(!st.pool_kept)
		return
	}

	st.pool_wait = true
	st.pool_kept = false
	s._pool_count += 1

	if !kept {
		// A new ticket is the largest: the waiter goes last.
		s._pool_tickets += 1
		st.pool_ticket = s._pool_tickets
		st.pool_prev, st.pool_next = s._pool_tail, nil

		if s._pool_tail == nil {
			s._pool_head = st
		} else {
			s._pool_tail.pool_next = st
		}

		s._pool_tail = st
		return
	}

	// The first waiter with a later ticket, or none: st goes before it.
	after: ^H2_Server_Stream
	at := s._pool_head

	for at != nil && at.pool_ticket < st.pool_ticket {
		after = at
		at = at.pool_next
	}

	st.pool_prev, st.pool_next = after, at

	if after == nil {
		s._pool_head = st
	} else {
		after.pool_next = st
	}

	if at == nil {
		s._pool_tail = st
	} else {
		at.pool_prev = st
	}
}

// Takes st off the pool waiters wherever it is among them.
h2_server_pool_leave :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	if !st.pool_wait {
		return
	}

	assert(s._pool_count > 0)

	if st.pool_prev == nil {
		s._pool_head = st.pool_next
	} else {
		st.pool_prev.pool_next = st.pool_next
	}

	if st.pool_next == nil {
		s._pool_tail = st.pool_prev
	} else {
		st.pool_next.pool_prev = st.pool_prev
	}

	st.pool_wait, st.pool_prev, st.pool_next = false, nil, nil
	s._pool_count -= 1
}

// Wakes as many pool waiters as the send pool has chunks free, first refused
// first, less those woken that have not had their turn (they are owed a
// chunk already): a request to the ready list among the woken at its head, a
// tunnel to its turn in this pass's tunnel step, unless the engine holds its
// write back (h2_server_pool_held): that one keeps its ticket and leaves the
// waiters (h2_server_pool_hold), and the chunk goes to the next. reclaim (at
// the pass's start): the tunnels woken before had that turn. One read of the
// pool and one of each tunnel it would wake, and none while nobody waits.
// pool_free counts chunks of frame_payload_bytes, and no DATA frame's chunk
// is larger (a chunk moved whole is no larger than a frame's payload,
// h2_server_body_movable; a copy is a frame's payload at most), so each
// woken waiter finds the room it was woken for. True when it woke any.
h2_server_pool_wake :: proc(s: ^H2_Server, reclaim: bool) -> bool {
	if reclaim {
		// The tunnels woken before had their turn in the tunnel step: one
		// that took no chunk let it go.
		for s._pool_tunnels != nil {
			h2_server_pool_unwake(s, s._pool_tunnels)
		}
	}

	head := s._pool_head

	if head == nil {
		return false
	}

	// A waiter's engine stream outlives its place among the waiters: a
	// request leaves them (h2_server_close, h2_server_unschedule) before its
	// handle is remembered for the reap, and the engine reaps only remembered
	// handles (h2_driver_reap), never one with an event still queued. A
	// tunnel's handle is remembered when its stream resets (h2_tunnel_event,
	// h2_tunnel_reset) while its request still waits, but the request closes
	// in the next output pass, whose h2_server_tunnels_poll comes before this
	// and before that pass's reap; a local reset also keeps its metadata
	// until the peer acknowledges a later checkpoint, which only the next
	// pass's input can carry. An aborted connection closes every request and
	// runs no output pass.
	output, ok := http2.connection_stream_output(&s._driver.engine, head.handle)
	assert(ok, "a pool waiter's stream is gone from the engine")

	free := output.pool_free - s._pool_woken
	count := 0

	for free > 0 && s._pool_head != nil {
		st := s._pool_head

		if st.tunnel != nil && h2_server_pool_held(s, st) {
			// The chunk goes to the next waiter: one woken for it could not
			// take it. The tunnel keeps its turn for when it can.
			h2_server_pool_hold(s, st, false)
			continue
		}

		h2_server_pool_leave(s, st)
		st.pool_woken = true
		s._pool_woken += 1
		free -= 1
		count += 1

		if st.tunnel == nil {
			h2_server_ready_woken(st)
			continue
		}

		// The tunnel's step runs with room in this pass's tunnel step.
		st.pool_prev, st.pool_next = nil, s._pool_tunnels
		if s._pool_tunnels != nil {
			s._pool_tunnels.pool_prev = st
		}

		s._pool_tunnels = st
		st.tunnel.dirty = true
	}

	return count > 0
}

// Whether the engine holds a waiting tunnel's write back (h2_tunnel_blocked):
// a wake would be wasted on it. Its stream is still there, as every pool
// waiter's is (h2_server_pool_wake).
h2_server_pool_held :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> bool {
	assert(st.tunnel != nil)
	output, ok := http2.connection_stream_output(&s._driver.engine, st.handle)
	assert(ok, "a pool waiter's stream is gone from the engine")

	return h2_tunnel_blocked(st.tunnel, output)
}

// The woken waiter st had its turn: it took its chunk, was refused again, or
// left. Nothing when it was not woken.
h2_server_pool_unwake :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	if !st.pool_woken {
		return
	}

	st.pool_woken = false
	s._pool_woken -= 1
	assert(s._pool_woken >= 0)

	if st.tunnel == nil {
		return
	}

	if st.pool_prev == nil {
		s._pool_tunnels = st.pool_next
	} else {
		st.pool_prev.pool_next = st.pool_next
	}

	if st.pool_next != nil {
		st.pool_next.pool_prev = st.pool_prev
	}

	st.pool_prev, st.pool_next = nil, nil
}

// Whether a request or tunnel not woken must leave the pool's chunks to the
// waiters: some wait, or were woken and have not had their turn.
h2_server_pool_barrier :: proc(s: ^H2_Server) -> bool {
	return s._pool_count > 0 || s._pool_woken > 0
}

// Puts st among the credit waiters: its stream's send window or the
// connection's is short of its next DATA frame (credit_least), so it takes
// no send pool chunk until the client grants credit. A pool waiter, or a
// woken one, leaves the pool waiters and gives the chunk it was woken for to
// the next (the pass's last h2_server_pool_wake), but keeps its ticket
// (pool_kept): once the credit comes, it waits for a chunk where it waited
// before. Waiting costs no visit: a request that waits for its own stream's
// window is woken by the engine's watch on each credit to it
// (h2_server_output_watch), and one that waits for the connection's by the
// pass that finds the connection's window grown (h2_server_credit_wake). Its
// deadlines stay in the heap, so a client that never grants credit still has
// the stream reset after response_idle_timeout.
h2_server_credit_park :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	assert(!st.request.closed)
	assert(st.tunnel == nil)
	assert(st.credit == .None)
	assert(st.credit_least > 0)
	output, ok := http2.connection_stream_output(&s._driver.engine, st.handle)
	assert(ok)
	assert(min(output.window, output.connection_window) < st.credit_least)

	if st.pool_wait || st.pool_woken {
		st.pool_kept = true
	}

	h2_server_pool_leave(s, st)
	h2_server_pool_unwake(s, st)

	if output.window < st.credit_least {
		st.credit = .Stream
		return
	}

	if s._credit_count == 0 || st.credit_least < s._credit_least {
		s._credit_least = st.credit_least
	}

	st.credit = .Connection
	st.credit_prev, st.credit_next = s._credit_tail, nil

	if s._credit_tail == nil {
		s._credit_head = st
	} else {
		s._credit_tail.credit_next = st
	}

	s._credit_tail = st
	s._credit_count += 1
}

// Takes st off the credit waiters, whatever credit it waited for.
h2_server_credit_leave :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	credit := st.credit
	st.credit = .None

	if credit != .Connection {
		assert(st.credit_prev == nil && st.credit_next == nil)
		return
	}

	assert(s._credit_count > 0)

	if st.credit_prev == nil {
		s._credit_head = st.credit_next
	} else {
		st.credit_prev.credit_next = st.credit_next
	}

	if st.credit_next == nil {
		s._credit_tail = st.credit_prev
	} else {
		st.credit_next.credit_prev = st.credit_prev
	}

	st.credit_prev, st.credit_next = nil, nil
	s._credit_count -= 1
}

// Wakes the requests that wait for the connection's send window, in the order
// they began to wait, once a WINDOW_UPDATE grew it to the smallest window one
// of them waits for (_credit_least): each joins the ready list, and its visit
// takes its chunk, waits for one where its ticket puts it, or waits for more
// credit, by then for a window past the one the connection has. One read of
// the engine, and none while nobody waits. True when it woke any.
h2_server_credit_wake :: proc(s: ^H2_Server) -> bool {
	head := s._credit_head

	if head == nil {
		return false
	}

	output, ok := http2.connection_stream_output(&s._driver.engine, head.handle)
	assert(ok)

	if output.connection_window < s._credit_least {
		return false
	}

	count := 0

	for s._credit_head != nil {
		st := s._credit_head
		assert(st.credit == .Connection)
		h2_server_credit_leave(s, st)
		h2_server_ready(st)
		count += 1
	}

	assert(s._credit_count == 0)
	return count > 0
}

// Puts a woken waiter on the ready list among the woken at its head, in
// ticket order, so the woken are visited first refused first, those woken in
// an earlier pass among them.
h2_server_ready_woken :: proc(st: ^H2_Server_Stream) {
	assert(st.pool_woken && !st.pool_wait && !st.request.closed)
	s := st.server
	h2_server_unready(s, st)
	h2_server_due_remove(s, st)
	before: ^H2_Server_Stream
	at := s._ready_head

	for at != nil && at.pool_woken && at.pool_ticket < st.pool_ticket {
		before = at
		at = at.ready_next
	}

	st.ready = true
	st.ready_prev, st.ready_next = before, at

	if before == nil {
		s._ready_head = st
	} else {
		before.ready_next = st
	}

	if at == nil {
		s._ready_tail = st
	} else {
		at.ready_prev = st
	}

	s._ready_count += 1
}

// Whether the request's tunnel may take a send pool chunk now
// (H2_Driver_Hooks.pool_admit): its turn came (woken), or the pool has room
// and no waiter comes first. A write refused waits its turn.
h2_server_pool_admit :: proc(
	owner: rawptr,
	state: ^H2_Tunnel_State,
	room, wants, blocked: bool,
) -> bool {
	s := cast(^H2_Server)owner
	st := cast(^H2_Server_Stream)state.owner

	if st.request.closed {
		return room && !blocked
	}

	if blocked {
		h2_server_pool_hold(s, st, wants)
		return false
	}

	if room && (st.pool_woken || !h2_server_pool_barrier(s)) {
		return true
	}

	// A write refused waits its turn, and so does a tunnel whose turn was
	// kept while the engine held it back: nothing else would ask for it.
	if wants || st.pool_kept {
		h2_server_pool_park(s, st)
	}

	return false
}

// The engine holds the tunnel's write back (h2_tunnel_blocked): a chunk it
// took would wait there, pinning the pool. It leaves the pool waiters, or
// gives up the chunk it was woken for (the next pass wakes the next waiter
// for it), but keeps its ticket (pool_kept), as a request that waits for
// credit does; a write refused so before it ever waited takes a ticket now.
// Once the engine lets it go, its readiness puts it back among the waiters
// where the ticket says (h2_server_pool_admit), so neither the credit nor
// its own frame's write sends it behind the waiters that came after it.
h2_server_pool_hold :: proc(s: ^H2_Server, st: ^H2_Server_Stream, wants: bool) {
	assert(st.tunnel != nil)
	assert(st.credit == .None)

	if st.pool_wait || st.pool_woken {
		st.pool_kept = true
	} else if wants && !st.pool_kept {
		s._pool_tickets += 1
		st.pool_ticket = s._pool_tickets
		st.pool_kept = true
	}

	h2_server_pool_leave(s, st)
	h2_server_pool_unwake(s, st)
}

// The request's tunnel took a send pool chunk (H2_Driver_Hooks.pool_took):
// its turn is spent.
h2_server_pool_took :: proc(owner: rawptr, state: ^H2_Tunnel_State) {
	st := cast(^H2_Server_Stream)state.owner
	h2_server_pool_unwake(cast(^H2_Server)owner, st)
	st.pool_kept = false
}

// The engine moved stream's output (http2.connection_output_watch): a frame
// of it was cut or written, or the client's credit grew its send window.
// Its request joins the ready list, so the next output pass sees the move
// (h2_server_output_moved) and the room it made, or the credit a request
// waiting for it (H2_Server_Credit.Stream) waited for.
h2_server_output_watch :: proc(user: rawptr, stream: http2.Stream_Handle) {
	s := cast(^H2_Server)user
	slot := int(stream.slot)

	if slot >= len(s._by_slot) {
		return
	}

	if st := s._by_slot[slot]; st != nil && st.handle == stream {
		h2_server_ready(st)
	}
}

// The requests whose tunnel closed join the ready list, which closes them in
// this pass.
h2_server_tunnels_poll :: proc(s: ^H2_Server) {
	for state in h2_driver_tunnel_slots(&s._driver) {
		if state == nil || !state.closed {
			continue
		}

		if st := cast(^H2_Server_Stream)state.owner; st != nil && st.tunnel == state {
			h2_server_ready(st)
		}
	}
}

// Files st under its engine stream slot, for the output watch. The index was
// reserved for every slot (h2_server_reserve).
h2_server_slot_set :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	slot := int(st.handle.slot)
	assert(slot >= 0 && slot < len(s._by_slot))
	s._by_slot[slot] = st
}

// The order of the deadline heap: a deadline of another runtime has passed
// (h2_driver_expired), so it comes first.
h2_server_due_key :: proc(s: ^H2_Server, deadline: Deadline) -> i64 {
	if s._driver.runtime == nil || deadline.epoch != s._driver.runtime.epoch {
		return min(i64)
	}

	return deadline.at
}

// Files a request leaving the ready list in the deadline heap at the
// earliest of its deadline and its body rate tick, if it has either.
h2_server_due_file :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	assert(!st.ready && !st.request.closed)
	due := h2_earlier(st.deadline, st.rate_check)

	if due == {} {
		h2_server_due_remove(s, st)
		return
	}

	if st.due_at != 0 {
		// The entry moves where its new time puts it, in place.
		if st.due == due {
			return
		}

		later := h2_server_due_key(s, due) > h2_server_due_key(s, st.due)
		st.due = due

		if later {
			h2_server_due_down(s, st.due_at - 1)
		} else {
			h2_server_due_up(s, st.due_at - 1)
		}

		return
	}

	// _due has a slot for each request the connection may hold
	// (h2_server_reserve).
	assert(s._due_count < len(s._due))
	st.due = due
	s._due[s._due_count] = st
	s._due_count += 1
	st.due_at = s._due_count
	h2_server_due_up(s, s._due_count - 1)
}

// Takes st's entry out of the deadline heap, if it has one: the last entry
// takes its place and moves up or down to where it belongs.
h2_server_due_remove :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	if st.due_at == 0 {
		return
	}

	i := st.due_at - 1
	assert(s._due[i] == st)
	st.due_at, st.due = 0, {}
	s._due_count -= 1
	last := s._due[s._due_count]
	s._due[s._due_count] = nil

	if i < s._due_count {
		h2_server_due_set(s, i, last)
		h2_server_due_up(s, i)
		h2_server_due_down(s, i)
	}
}

// Puts st at place i of the deadline heap.
h2_server_due_set :: proc(s: ^H2_Server, i: int, st: ^H2_Server_Stream) {
	s._due[i] = st
	st.due_at = i + 1
}

h2_server_due_less :: proc(s: ^H2_Server, a, b: ^H2_Server_Stream) -> bool {
	return h2_server_due_key(s, a.due) < h2_server_due_key(s, b.due)
}

h2_server_due_up :: proc(s: ^H2_Server, at: int) {
	i := at

	for i > 0 {
		parent := (i - 1) / 2

		if !h2_server_due_less(s, s._due[i], s._due[parent]) {
			break
		}

		child := s._due[i]
		h2_server_due_set(s, i, s._due[parent])
		h2_server_due_set(s, parent, child)
		i = parent
	}
}

h2_server_due_down :: proc(s: ^H2_Server, at: int) {
	i := at

	for {
		least := i
		left, right := 2 * i + 1, 2 * i + 2

		if left < s._due_count && h2_server_due_less(s, s._due[left], s._due[least]) {
			least = left
		}

		if right < s._due_count && h2_server_due_less(s, s._due[right], s._due[least]) {
			least = right
		}

		if least == i {
			break
		}

		parent := s._due[i]
		h2_server_due_set(s, i, s._due[least])
		h2_server_due_set(s, least, parent)
		i = least
	}
}

// The requests whose entry in the deadline heap came due by the pass's
// clock join the ready list, which judges them. The clock is kept
// (_due_clock).
h2_server_due_take :: proc(s: ^H2_Server) {
	d := &s._driver
	s._due_clock = h2_driver_now(d) if d.runtime != nil else {}

	for s._due_count > 0 && h2_driver_expired(d, s._due[0].due) {
		// An entry of a request on the ready list already only ends.
		st := s._due[0]
		h2_server_due_remove(s, st)
		h2_server_ready(st)
	}
}

// Under ODIN_TEST, after each output pass: a request off the ready list has
// nothing to do before its entry in the deadline heap comes due. No
// deadline of it had passed by the clock the pass took the heap's due
// entries on, the engine did not move its output since its last visit (under
// a deadline the handler fixed too), a step it has to take is held back by
// output of its own the engine still holds or it waits among the pool
// waiters, its body's rate is not measured and its tunnel is open; its
// entry's time is no later than its deadline and its rate tick, each read
// again, and the heap is in order with every entry where its request says.
// Only a request no engine opened may have no output to read. A request the
// pass would strand is never visited again.
h2_server_ready_check :: proc(s: ^H2_Server) {
	d := &s._driver
	taken := s._due_clock
	on_list := 0

	for st in s._requests[:min(s._slot_from, len(s._requests))] {
		assert(st != nil, "every slot below _slot_from is in use")
	}

	for st, slot in h2_server_slots(s) {
		if st == nil {
			continue
		}

		assert(st.request.id._slot == slot || st.request.id == {}, "a request's id names its slot")
		// The engine slot holds the request, or, once its stream was
		// remembered and reaped while its handler holds the request, another
		// stream's request.
		if st.handle.stream_id != 0 && int(st.handle.slot) < len(s._by_slot) {
			entry := s._by_slot[st.handle.slot]

			if entry != st {
				assert(st.remembered, "a request is found by its stream")
				assert(entry == nil || entry.handle != st.handle, "a slot holds one stream")
			}
		}
	}

	for at := s._ready_head; at != nil; at = at.ready_next {
		assert(at.ready && !at.request.closed, "the ready list holds an open request")
		on_list += 1
	}

	assert(on_list == s._ready_count, "the ready list counts what it holds")
	assert(s._due_count <= len(s._due), "the deadline heap holds what fits")

	for i in 0 ..< s._due_count {
		st := s._due[i]
		assert(st != nil && st.due_at == i + 1, "a heap entry knows its place")
		assert(st.due != {}, "a heap entry has a time")
		assert(!st.request.closed, "a heap entry is an open request")
		if i > 0 {
			parent := s._due[(i - 1) / 2]
			assert(
				h2_server_due_key(s, parent.due) <= h2_server_due_key(s, st.due),
				"the deadline heap is in order",
			)
		}
	}

	for st in h2_server_slots(s) {
		if st == nil {
			continue
		}

		if st.due_at != 0 {
			assert(
				st.due_at <= s._due_count && s._due[st.due_at - 1] == st,
				"a request's heap place holds it",
			)
		} else {
			assert(st.due == {}, "a request without a heap entry keeps no time")
		}

		if st.ready || st.request.closed {
			continue
		}

		due := h2_earlier(st.deadline, st.rate_check)

		if due != {} {
			assert(st.due_at != 0, "a request with a deadline is off the ready list and the heap")
			assert(
				h2_server_due_key(s, st.due) <= h2_server_due_key(s, due),
				"a deadline comes before its entry in the heap",
			)
			// By the clock the pass took the heap's due entries on: a later
			// read may find a deadline the pass set from it passed already.
			assert(
				taken == {} || h2_server_due_key(s, st.due) > taken.at,
				"a request off the ready list is due",
			)
		}

		assert(!h2_server_body_rated(s, st), "a measured body is off the ready list")
		assert(st.tunnel == nil || !st.tunnel.closed, "a closed tunnel is off the ready list")

		output, ok := http2.connection_stream_output(&d.engine, st.handle)

		if !ok {
			// Only a request no engine ever opened (one a test built by
			// hand) has no output to read.
			assert(st.handle.owner_id == 0, "an open request's stream is gone from the engine")
			continue
		}

		if st.head_sent {
			held := output.chunks + output.frames
			assert(
				held >= st.output_held && output.data_sent <= st.output_sent,
				"a request whose output moved is off the ready list",
			)
		}

		if st.pool_wait && st.tunnel == nil {
			// A request waits for a chunk for its body: its head is sent
			// and its exchange has more.
			assert(
				st.head_sent && !st.final_sent && h2_server_exchange_ready(st),
				"a pool waiter has no body chunk to send",
			)
		}

		assert(st.tunnel == nil || !st.pool_wait || !st.tunnel.closed, "a closed tunnel waits")

		// A request waiting for credit has a body chunk to send and no
		// window for it, which the credit's arrival brings it back for: the
		// engine's watch when it is its own stream's, the pass's read of the
		// connection's window when it is the connection's.
		switch st.credit {
		case .None:
		case .Stream:
			assert(output.window < st.credit_least, "a request waits for a stream window it has")
		case .Connection:
			assert(
				output.connection_window < st.credit_least,
				"a request waits for a connection window it has",
			)
		}

		if st.credit != .None {
			assert(st.tunnel == nil, "a tunnel waits for credit on the server's lists")
			assert(!st.pool_wait && !st.pool_woken, "a credit waiter waits for a chunk")
			assert(
				st.head_sent && !st.final_sent && h2_server_exchange_ready(st),
				"a credit waiter has no body chunk to send",
			)
		}

		// What brings a request off the list back: a move of output of its
		// own the engine still holds (a frame, a chunk, an end not yet
		// framed), which the engine's watch reports, a free pool chunk,
		// which wakes the waiters, or the credit a credit waiter waits for.
		// A request with a step to take (the end of a response sent whole,
		// the server's own answer, its exchange's answer or body) and none of
		// these is never visited again. One whose own output is queued may
		// have room now (a write of another stream's frame lifted the pool's
		// lookahead): its own write brings it back.
		own := output.frames > 0 || output.chunks > 0 || output.end
		steps := st.final_sent || st.oversized || h2_server_exchange_ready(st)
		assert(
			!steps || own || st.pool_wait || st.credit != .None,
			"a request with a step to take is off the ready list with nothing to bring it back",
		)
	}

	h2_server_pool_check(s)
	h2_server_credit_check(s)
}

// Under ODIN_TEST: the connection's credit waiters are linked and counted as
// they are, each an open request waiting for the connection's window, and
// the smallest window any waits for is no less than _credit_least, which
// the connection's has not reached (the pass that found it reached woke them
// all).
h2_server_credit_check :: proc(s: ^H2_Server) {
	waiting := 0
	prior: ^H2_Server_Stream

	for at := s._credit_head; at != nil; at = at.credit_next {
		assert(at.credit == .Connection && !at.request.closed, "a credit waiter is an open request")
		assert(at.credit_prev == prior, "the credit waiters are linked both ways")
		assert(at.credit_least >= s._credit_least, "a credit waiter waits for less than counted")
		prior = at
		waiting += 1
	}

	assert(prior == s._credit_tail && waiting == s._credit_count, "the credit waiters are counted")

	if waiting == 0 {
		return
	}

	output, ok := http2.connection_stream_output(&s._driver.engine, s._credit_head.handle)
	assert(ok, "a credit waiter's stream is gone from the engine")
	assert(
		output.connection_window < s._credit_least,
		"the connection's window reached what requests wait for",
	)
}

// Under ODIN_TEST: the pool waiters are linked and counted as they are, each
// an open request marked waiting; the woken are counted, requests on the
// ready list and tunnels waiting for their turn; and the pool has no chunk
// free for the waiters past the woken, which take the chunks first.
h2_server_pool_check :: proc(s: ^H2_Server) {
	waiting := 0
	prior: ^H2_Server_Stream

	for at := s._pool_head; at != nil; at = at.pool_next {
		assert(at.pool_wait && !at.request.closed, "a pool waiter is an open request")
		assert(at.pool_prev == prior, "the pool waiters are linked both ways")
		prior = at
		waiting += 1
	}

	assert(prior == s._pool_tail && waiting == s._pool_count, "the pool waiters are counted")
	woken := 0

	for at := s._ready_head; at != nil; at = at.ready_next {
		if at.pool_woken && at.tunnel == nil {
			woken += 1
		}
	}

	for at := s._pool_tunnels; at != nil; at = at.pool_next {
		assert(at.pool_woken && at.tunnel != nil && !at.pool_wait, "a woken tunnel waits its turn")
		woken += 1
	}

	assert(woken == s._pool_woken, "the woken waiters are counted")

	if waiting == 0 {
		return
	}

	output, ok := http2.connection_stream_output(&s._driver.engine, s._pool_head.handle)
	assert(ok, "a pool waiter's stream is gone from the engine")
	assert(output.pool_free <= woken, "a free pool chunk is left while requests wait for one")
}

// Restarts the response idle timeout of a stream whose head was sent when its
// response moved since the last pass: the Stream took one of its frames
// (fewer of its chunks and frames are held now than then), or flow control
// let more of its body be framed (data_sent grew, as when the client grants
// less than a chunk and each grant lets part of one chunk out). A
// WINDOW_UPDATE alone is not progress: credit below the engine's minimum DATA
// frame (H2_Limits.data_frame_min_bytes) moves no octet, so a client that
// dribbles credit is reset like one that grants none. A deadline the handler
// fixed (h2_response_deadline) is not restarted, but the output's state is
// kept all the same, so a move of it is always seen (h2_server_ready_check).
// The output it read, if it read one, is the output's state for the visit's
// first step (h2_server_output).
h2_server_output_moved :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
) -> (
	output: http2.Stream_Output,
	read: bool,
) {
	if !st.head_sent {
		return {}, false
	}

	ok: bool
	output, ok = http2.connection_stream_output(&s._driver.engine, st.handle)

	if !ok {
		return {}, false
	}

	held := output.chunks + output.frames
	moved := held < st.output_held || output.data_sent > st.output_sent

	if moved && !st.deadline_set {
		st.deadline = h2_server_stream_deadline(s, st)
	}

	st.output_held = held
	st.output_sent = output.data_sent
	return output, true
}

// The engine refused a response's HEADERS for good: the stream is reset with
// INTERNAL_ERROR (RFC 9113 section 5.4.2 ends a stream that cannot go on with
// RST_STREAM; section 7 names INTERNAL_ERROR for an endpoint's own failure)
// and the request closes. A field section past a bound that does not change
// for the stream (the peer's SETTINGS_MAX_HEADER_LIST_SIZE among them,
// Header_Section_Oversized) ends the request with .Capacity, as
// h2_response_head_check refuses one past the server's own limits.
h2_server_output_failed :: proc(s: ^H2_Server, st: ^H2_Server_Stream, sent: http2.Error) {
	if sent == http2.HTTP2_Error.Header_Section_Oversized {
		st.reason = .Capacity
	}

	_ = http2.connection_reset(&s._driver.engine, st.handle, .Internal_Error)
	h2_server_close(s, st, true)
}

// Whether a response body chunk may go to the engine itself instead of a
// copy of it. Its storage must be no larger than a frame's payload, its
// allocator must outlive the connection, since the engine frees the chunk once
// the frame is written or the stream reset, which may be after the request
// ended and the handler freed what it had, and its charge must stay where it
// is, since the engine charges what it takes to the connection's scope:
// - with a scoped connection, an allocation of a budget allocator, whole, that
//   a scope within the connection's already charges (a request's): the
//   engine takes it as it is charged, and the allocation holds its own
//   reference to the allocator's Binding. One a sibling scope or another root
//   charges would be rebound to the connection or refused, and one that is
//   not a whole allocation refused;
// - with an unscoped connection, an allocation of the server's own allocator,
//   which the engine's copies come from.
// Anything else is copied, a chunk with a custom release among it: its owner
// may expect it back once the request ends.
h2_server_body_movable :: proc(s: ^H2_Server, chunk: ^owned.Chunk) -> bool {
	d := &s._driver

	// The send pool keeps room for a frame's payload, and charges a chunk's
	// whole storage.
	if chunk.release != nil || len(chunk.storage) > d.limits.frame_payload_bytes {
		return false
	}

	allocator := chunk.allocator

	if d.scope != (budget.Scope{}) {
		info, valid := budget.allocation_info(allocator, raw_data(chunk.storage))

		return valid && info.size == len(chunk.storage) && budget.covers(info.scope, d.scope)
	}

	return(
		!budget.is_managed_allocator(allocator) &&
		allocator.procedure == d.allocator.procedure &&
		allocator.data == d.allocator.data \
	)
}

// One step of one stream's response. True on progress. wait is .Credit when
// DATA was not queued because the stream's or the connection's send window is
// short of a frame (h2_server_credit_park), and .Pool when the send pool is
// full: the output pass takes no step of any later stream and keeps this one
// at the head of the ready list, so the chunk a written frame gives back is
// offered to it first, not to a stream that already has one. The pool has
// no chunk free for anyone, so later streams' steps would only be refused
// too. A HEADERS refusal (the output queue full) is not that: the stream
// stays on the list for the next pass and the others go on.
//
// known: the stream's output as the caller read it, with nothing queued or
// written since (h2_server_output_moved); nil reads it.
h2_server_output :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
	wait: ^H2_Server_Wait,
	known: ^http2.Stream_Output = nil,
) -> bool {
	d := &s._driver
	output, ok := http2.Stream_Output{}, true

	if known != nil {
		output = known^
	} else {
		output, ok = http2.connection_stream_output(&d.engine, st.handle)
	}

	if !ok {
		h2_server_close(s, st, true)
		return true
	}

	if !h2_output_room(output) {
		// Output of its own the engine holds (a chunk, an end, a frame)
		// holds its next step back, and its move, which the engine's watch
		// reports, brings the stream back. That is so when only the send
		// pool's lookahead holds the next chunk back (its one frame is
		// queued): the stream is no pool waiter, where it would take a wake
		// it may not be able to use (the lookahead wants a chunk for every
		// active stream).
		return false
	}

	if st.final_sent {
		if output.frames > 0 {
			// The response's last frame is still being written.
			return false
		}

		// The response left. RFC 9113 section 8.1: a server that answered
		// before the request ended resets with NO_ERROR, so the client stops
		// sending a body nobody reads.
		if !st.input.end && !st.reset_sent {
			_ = http2.connection_reset(&d.engine, st.handle, .No_Error)
			st.reset_sent = true
		}

		h2_server_close(s, st, st.oversized)
		return true
	}

	if st.oversized {
		// 413 (431 for a head past the limits) with END_STREAM in place of
		// the handler's answer; the branch above then resets with NO_ERROR
		// while the client still sends.
		status := st.answer if st.answer != 0 else 413
		defer h2_driver_response_fields_settle(d)
		fields, built := h2_driver_response_fields(
			d,
			status,
			nil,
			0,
			true,
			st.request.method,
			h2_driver_date(d),
		)
		sent: http2.Error = .Invalid_State
		if built {
			sent = http2.connection_send_headers(&d.engine, st.handle, fields, true)
		}

		if sent == http2.HTTP2_Error.Limit_Exceeded {
			// The output queue is full: tried again on the next pass.
			d.yield = true
			h2_server_ready(st)
			return false
		}

		if sent != nil {
			_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
			h2_server_close(s, st, true)
			return true
		}

		st.head_sent, st.final_sent = true, true
		st.deadline = h2_server_stream_deadline(s, st)
		return true
	}

	x := st.exchange

	if x == nil {
		return false
	}

	#partial switch x.state {
	case .Producing, .Finishing:
	case .Cancelled:
		_ = http2.connection_reset(&d.engine, st.handle, .Cancel)
		st.reason = .Host_Cancelled
		h2_server_close(s, st, true)
		return true
	case:
		_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
		st.reason = .Host_Cancelled
		h2_server_close(s, st, true)
		return true
	}

	method := st.request.method

	if !st.head_sent {
		head, have := exchange_head(x)

		if !have {
			return false
		}

		defer h2_driver_response_fields_settle(d)
		fields, built := h2_driver_response_fields(
			d,
			head.status,
			head.headers,
			head.content_length,
			true,
			method,
			h2_driver_date(d),
		)

		if !built {
			_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
			h2_server_close(s, st, true)
			return true
		}

		sent := http2.connection_send_headers(&d.engine, st.handle, fields, false)

		if sent == http2.HTTP2_Error.Limit_Exceeded {
			// The output queue is full: tried again on the next pass.
			d.yield = true
			h2_server_ready(st)
			return false
		}

		if sent != nil {
			h2_server_output_failed(s, st, sent)
			return true
		}

		st.head_sent = true
		st.deadline = h2_server_stream_deadline(s, st)
		return true
	}

	if body, have := exchange_body(x); have && len(body) > st.offset {
		if method == "HEAD" {
			// A response to HEAD carries no content (RFC 9113 section
			// 8.1.1), whatever method the handler initialised its exchange
			// with: the chunk is released unsent, as the HTTP/1.1 server
			// drops it (_body_allowed), and the head's content-length still
			// names the representation. A client that got DATA here would
			// reset the stream (this library's own does).
			st.offset = 0
			_ = exchange_release_body(x)
			h2_server_wake(st)
			return true
		}

		source := body[st.offset:]
		open := min(output.window, output.connection_window)
		least := min(i64(http2.data_frame_min_effective(d.limits)), i64(len(source)))

		if open < least {
			// Flow control lets none of a frame out (output_window_short):
			// the engine would hold the chunk, and the send pool with it,
			// until the client grants credit, which one that never does
			// would make every other stream wait for a chunk until
			// response_idle_timeout. The stream takes none until the credit
			// comes (h2_server_credit_park). A head, a trailer section and
			// an empty end carry no flow-controlled octet and do not wait.
			st.credit_least = least
			wait^ = .Credit
			return false
		}

		if !output.room || h2_server_pool_barrier(s) && !st.pool_woken {
			// The send pool holds every chunk it may (other streams' DATA
			// waits to be framed or written), or streams refused before
			// this one wait for its next chunks: the stream waits among the
			// pool waiters (h2_server_pool_park). Asking the engine would
			// only be refused, and yielding for that would resume the task
			// at once to be refused again; the pool's room comes back with
			// a write, which runs the next pass, which wakes the waiters.
			wait^ = .Pool
			return false
		}

		// No more than the window lets out, so the engine frames the whole
		// chunk at its next flush and none of it is held for credit. Two
		// streams may each take the connection's window before either is
		// framed: the second's rest then waits for the connection's credit,
		// which every stream waits for alike.
		amount := min(len(source), d.limits.frame_payload_bytes, int(open))
		chunk: owned.Chunk
		charge: budget.Lease
		taken := false

		if st.offset == 0 && amount == len(body) {
			// A chunk that is one frame whole goes to the engine itself,
			// uncopied, when its storage outlives the connection
			// (h2_server_body_movable).
			if front, waits := exchange_body_chunk(x); waits && h2_server_body_movable(s, front) {
				charge, taken = exchange_take_body(x, &chunk)
			}
		}

		if !taken {
			copied: owned.Error
			chunk, copied = owned.copy_bounded(source[:amount], amount, d.allocator)

			if copied != nil {
				// The allocator refused the frame's copy. Retrying would yield
				// on every pass for as long as it refuses: the stream ends here.
				_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
				h2_server_close(s, st, true)
				return true
			}
		}

		// The frame that carries the last octet of a finished body without
		// trailers ends the stream: a client that has the body has the end
		// with it, and does not close the connection while a separate empty
		// DATA FIN still waits to be written, which would end the request
		// reset though its response arrived.
		last :=
			x.state == .Finishing &&
			len(st.response_trailers) == 0 &&
			st.sent + i64(amount) == x.produced_bytes
		sent := http2.connection_send_data(&d.engine, st.handle, &chunk, last)

		if sent != nil {
			if taken {
				// The engine refused it as it was: the exchange keeps it.
				exchange_return_body(x, &chunk, charge)
			} else {
				owned.destroy(&chunk)
			}

			if sent == http2.HTTP2_Error.Limit_Exceeded {
				d.yield = true
				wait^ = .Pool
				return false
			}

			_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
			h2_server_close(s, st, true)
			return true
		}

		// The engine charged the chunk it took to its own send pool. A
		// woken waiter took the chunk it was woken for, and a waiter that
		// left for credit took its turn.
		h2_server_pool_unwake(s, st)
		st.pool_kept = false
		budget.release(&charge)
		st.offset += amount
		st.sent += i64(amount)
		if taken {
			st.offset = 0
			h2_server_wake(st)
		} else if st.offset == len(body) {
			st.offset = 0
			_ = exchange_release_body(x)
			// Room in the exchange: the handler may submit more.
			h2_server_wake(st)
		}

		if last {
			// Empty chunks behind the last octet carry nothing.
			for exchange_release_body(x) {}
			_ = exchange_complete(x)
			h2_server_unanswer(st)
			st.final_sent = true
		}

		st.deadline = h2_server_stream_deadline(s, st)
		return true
	} else if have && len(body) == 0 {
		// An empty chunk carries nothing.
		_ = exchange_release_body(x)
		h2_server_wake(st)
		return true
	}

	if x.state != .Finishing {
		return false
	}

	if len(st.response_trailers) > 0 {
		defer h2_driver_response_fields_settle(d)
		fields, built := h2_driver_response_fields(d, 0, st.response_trailers, -1, false)

		if !built {
			_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
			h2_server_close(s, st, true)
			return true
		}

		sent := http2.connection_send_trailers(&d.engine, st.handle, fields)

		if sent == http2.HTTP2_Error.Limit_Exceeded {
			// The output queue is full: tried again on the next pass.
			d.yield = true
			h2_server_ready(st)
			return false
		}

		if sent != nil {
			h2_server_output_failed(s, st, sent)
			return true
		}

	} else {
		// A zero-byte DATA FIN needs no payload backing.
		empty: owned.Chunk
		empty, _ = owned.copy_bounded(nil, 0, d.allocator)
		sent := http2.connection_send_data(&d.engine, st.handle, &empty, true)

		if sent != nil {
			owned.destroy(&empty)
			if sent == http2.HTTP2_Error.Limit_Exceeded {
				// An empty chunk takes nothing from the send pool: tried
				// again on the next pass, as a refused HEADERS is.
				d.yield = true
				h2_server_ready(st)
				return false
			}

			_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
			h2_server_close(s, st, true)
			return true
		}
	}

	_ = exchange_complete(x)
	h2_server_unanswer(st)
	st.final_sent = true
	st.deadline = h2_server_stream_deadline(s, st)

	return true
}

// Builds a response field section in fields and names (Saba 1239-1290,
// 1807-1865): :status when status is nonzero, then the headers lowercased
// without the fields HTTP/2 forbids or content-length, each value without the
// SP and HTAB at either end (http.header_value_trim: a padded value would be
// malformed, RFC 9113 section 8.2.1), then content-length from the head when
// with_length and the response may carry one (also for HEAD), then date (an
// IMF-fixdate, http.DATE_LENGTH octets; none when empty) as the date field
// when status is final and the headers have no date field (RFC 9110 section
// 6.6.1). False when the section does not fit.
h2_response_fields :: proc(
	fields: []hpack.Field,
	names: []u8,
	status: int,
	headers: []http.Header,
	content_length: i64,
	with_length: bool,
	method := "",
	date := "",
) -> (
	[]hpack.Field,
	bool,
) {
	dated := false
	count, used := 0, 0

	if status != 0 {
		if status < 100 || status > 999 || len(names) < 3 {
			return nil, false
		}

		names[0] = u8('0' + status / 100)
		names[1] = u8('0' + status / 10 % 10)
		names[2] = u8('0' + status % 10)
		used = 3
		fields[0] = { ":status", string(names[:3]), false }
		count = 1
	}

	for header in headers {
		// Room stays for content-length and date.
		if count >= len(fields) - 2 || len(header.name) > len(names) - used {
			return nil, false
		}

		start := used

		for c in transmute([]u8)header.name {
			names[used] = c + 32 if c >= 'A' && c <= 'Z' else c
			used += 1
		}

		lower := string(names[start:used])

		if http.response_header_forbidden_h2_h3(lower) || lower == "content-length" {
			used = start
			continue
		}

		dated = dated || lower == "date"
		fields[count] = { lower, http.header_value_trim(header.value), false }
		count += 1
	}

	if with_length &&
	   content_length >= 0 &&
	   status >= 200 &&
	   status != 204 &&
	   status != 304 &&
	   (http.response_body_allowed(status, method) || method == "HEAD") {
		if count >= len(fields) || len(names) - used < 20 {
			return nil, false
		}

		text := strconv.write_int(names[used:], content_length, 10)
		used += len(text)
		fields[count] = { "content-length", text, false }
		count += 1
	}

	if date != "" && status >= 200 && !dated {
		assert(len(date) == http.DATE_LENGTH)
		if count >= len(fields) || len(names) - used < http.DATE_LENGTH {
			return nil, false
		}

		text := string(names[used:used + copy(names[used:], date)])
		used += len(text)
		fields[count] = { "date", text, false }
		count += 1
	}

	return fields[:count], true
}

// h2_response_fields in d's scratch, which grows, up to d.fields_max fields and
// d.names_max octets, until the section fits: false only when it does not fit
// those bounds, or the scratch could not grow.
h2_driver_response_fields :: proc(
	d: ^H2_Driver,
	status: int,
	headers: []http.Header,
	content_length: i64,
	with_length: bool,
	method := "",
	date := "",
) -> (
	[]hpack.Field,
	bool,
) {
	// A status no section can carry is refused before any growth.
	if status != 0 && (status < 100 || status > 999) {
		return nil, false
	}

	for {
		fields, fits := h2_response_fields(
			d.fields,
			d.names,
			status,
			headers,
			content_length,
			with_length,
			method,
			date,
		)

		if fits {
			return fields, true
		}

		grown := false

		if len(d.fields) < d.fields_max {
			grown = h2_grow(&d.fields, min(2 * len(d.fields), d.fields_max), d.allocator)
		}

		if len(d.names) < d.names_max {
			grown = h2_grow(&d.names, min(2 * len(d.names), d.names_max), d.allocator) || grown
		}

		if !grown {
			return nil, false
		}
	}
}

// After a section is sent: scratch that grew past H2_FIELDS_KEEP fields or
// H2_NAMES_KEEP octets goes back to its initial size, as HPACK's stage does,
// so a connection between responses holds a small one. A refused allocation
// keeps the larger scratch.
h2_driver_response_fields_settle :: proc(d: ^H2_Driver) {
	if len(d.fields) > H2_FIELDS_KEEP {
		if fields, allocation := make([]hpack.Field, H2_FIELDS_INITIAL, d.allocator);
		   allocation == nil {
			delete(d.fields, d.allocator)
			d.fields = fields
		}
	}

	if len(d.names) > H2_NAMES_KEEP {
		if names, allocation := make([]u8, H2_NAMES_INITIAL, d.allocator); allocation == nil {
			delete(d.names, d.allocator)
			d.names = names
		}
	}
}

// Replaces slice with one of length n holding its elements; false when the
// allocation fails, which leaves slice as it was.
h2_grow :: proc(slice: ^[]$T, n: int, allocator: mem.Allocator) -> bool {
	if n <= len(slice) {
		return false
	}

	next, allocation := make([]T, n, allocator)

	if allocation != nil {
		return false
	}

	copy(next, slice^)
	delete(slice^, allocator)
	slice^ = next
	return true
}

// One pass of the resume loop, run after the connection has been driven;
// last when no other pass follows in this resume.
h2_server_pass :: proc(s: ^H2_Server, last: bool) -> bool {
	d := &s._driver
	progress := false

	if !d.closing {
		if h2_server_check_shutdown(s) {
			progress = true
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
	}

	if h2_server_run_handlers(s) {
		progress = true
	}

	if !d.closing {
		if h2_server_outputs(s) {
			progress = true
		}

		if h2_driver_tunnels(d) {
			progress = true
		}

		// Handlers whose stream changed in the steps above run in this pass.
		if h2_server_run_handlers(s) {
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

		// What the passes queue goes out together: once a pass finds nothing
		// else to do, once a whole write's worth waits, or in the pass that
		// ends the resume (the last, or one that yields), so the responses to
		// every request the input carried share one write. A handler that
		// keeps yielding ends every resume on a yield: its connection's
		// other output must not wait for it. Only the rest of a burst of
		// input may hold it, for a few resumes (h2_driver_output_held). A
		// control frame (a WINDOW_UPDATE, a SETTINGS or PING acknowledgement)
		// never waits: the peer may be blocked on it, and nothing it holds
		// back would come to fill the write.
		ends := last || d.yield

		if h2_driver_write_due(d, progress, ends) {
			d.held_resumes = 0

			if h2_driver_write(d) {
				progress = true
			}

		} else if ends {
			d.held_resumes += 1
		}

		// After the write, not with the other deadlines: output the client
		// made room for while the task was not running goes first, and only
		// a write the Stream still refuses can cut the connection.
		if h2_driver_write_stall(d) {
			progress = true
		}

		if h2_driver_output_rate(d) {
			progress = true
		}

		if h2_driver_finished(d) {
			d.closing = true
			h2_server_close_all(s)
			progress = true
		}
	}

	return progress
}

// Acts on h2_server_shutdown: GOAWAY now, and the drain deadline, if any.
h2_server_check_shutdown :: proc(s: ^H2_Server) -> bool {
	d := &s._driver

	if !s._stop_seen && intrinsics.atomic_load_explicit(&s._shutdown, .Acquire) {
		at := intrinsics.atomic_load_explicit(&s._shutdown_at, .Relaxed)
		epoch := intrinsics.atomic_load_explicit(&s._shutdown_epoch, .Relaxed)
		s._stop_seen = true
		// Zero: no drain deadline; the open requests finish however long
		// their own timeouts let them take. A connection already draining
		// for its age takes the shutdown's deadline.
		s._drain = { at = at, epoch = epoch } if at != 0 else {}
		if s._draining {
			return true
		}
	}

	aged := s._aged_at != {} && h2_driver_expired(d, s._aged_at)

	if !s._draining {
		if !s._stop_seen && !aged {
			return false
		}

		s._draining = true
		h2_driver_shutdown(d, barrier = s._stop_seen)
		// Every tunnel steps in this pass: a websocket session sees the
		// shutdown there and closes with 1001 (h2_tunnel_server_draining).
		for state in h2_driver_tunnel_slots(d) {
			if state != nil {
				state.dirty = true
			}
		}

		return true
	}

	h2_driver_shutdown(d, barrier = s._stop_seen)
	if s._drain != {} && h2_driver_expired(d, s._drain) {
		s._drain = {}
		h2_server_close_all(s, .Host_Cancelled)
		return true
	}

	return false
}

// The closing connection: close the Stream, then wait for its quiescence and
// for every handler to return .Done. finished reports that result is final.
h2_server_close_step :: proc(s: ^H2_Server) -> (result: Resume_Result, finished: bool) {
	d := &s._driver
	_ = h2_server_run_handlers(s)

	if !d.stream_closed {
		if h2_driver_abortive(d) {
			stream_abort(d.stream)
			d.stream_closed = true
		} else {
			deadline := d.close_deadline

			if deadline == {} {
				deadline = h2_driver_after(d, d.close_timeout)
				d.close_deadline = deadline
			}

			if stream_close(d.stream, deadline) != .Pending {
				d.stream_closed = true
			}
		}
	}

	if d.stream_closed &&
	   (d.stream_settled || stream_quiescent(d.stream)) &&
	   !h2_server_any_request(s) {
		h2_server_publish_stats(s)
		return .Done, true
	}

	return .Waiting, false
}

// The earliest per-request deadline and the drain deadline. The requests off
// the ready list have theirs in the deadline heap, whose first entry is the
// earliest; those on it are looked at one by one.
h2_server_next_deadline :: proc(s: ^H2_Server) -> Deadline {
	wake := s._drain

	if !s._draining {
		wake = h2_earlier(wake, s._aged_at)
	}

	if s._due_count > 0 {
		wake = h2_earlier(wake, s._due[0].due)
	}

	for st := s._ready_head; st != nil; st = st.ready_next {
		wake = h2_earlier(wake, st.deadline)
		wake = h2_earlier(wake, st.rate_check)
	}

	return wake
}

// Ticks the connection's output account and each request body's account up
// to now, each gate as it is (before the handlers run), or skips the time
// since that tick (after them): handler time is not charged to the client,
// as HTTP/1.1's h1_transfer_resume keeps it out. Only an account the client
// is waited on needs either: one that is not charges nothing at its next
// tick, which sets its clock (http.rate_tick). So the clock is read only
// when an account waits, and a pass whose handlers ran reads it again only
// when something after them needs it.
h2_server_rate_accounts :: proc(s: ^H2_Server, skip: bool) {
	d := &s._driver
	now: i64
	read := false

	if d.output.waiting {
		now, read = h2_driver_after(d, 0).at, true
		h2_rate_step(&d.output, now, skip)
	}

	if s._rated == 0 {
		return
	}

	for st in h2_server_slots(s) {
		if st == nil || !st.rate_begun || !st.rate.waiting {
			continue
		}

		if !read {
			now, read = h2_driver_after(d, 0).at, true
		}

		h2_rate_step(&st.rate, now, skip)
	}
}

// An account the client is waited on: ticked to now with its gate as it is,
// or, with skip, the time since its last tick left uncharged.
h2_rate_step :: proc(account: ^HTTP_Rate_Account, now: i64, skip: bool) {
	assert(account.waiting)

	if skip {
		http.rate_skip(account, now)
	} else {
		http.rate_tick(account, now, account.waiting)
	}
}

// The minimum-progress rule (H2_Server_Config.body_min_rate): ticks the
// request body's account (http.Rate_Account) and says whether it keeps the
// rate. The time since the last tick is charged when the client had room for
// a full frame on the stream and the connection then (the gate: the
// application wants the body and flow control does not hold the client
// back), at most one tick of it however late this runs; the octets received
// since come off it at the rate, with at most one grace of credit.
// rate_check is the next tick, at most a tick on, sooner when the body fails
// by then if nothing more arrives; with no room there is nothing to wait for
// (DATA, or the application's reads, bring the next tick).
h2_server_body_rate :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> bool {
	config := &s._config
	st.rate_check = {}
	rate := i64(config.body_min_rate if st.rate_override == 0 else st.rate_override)

	if rate < 0 || st.input.end || st.tunnel != nil || st.oversized {
		return true
	}

	d := &s._driver

	if !st.rate_begun {
		st.rate_begun = true
		s._rated += 1
		http.rate_begin(&st.rate, rate, config.body_rate_grace)
	}

	st.rate.rate = rate
	receive, ok := http2.connection_stream_receive(&d.engine, st.handle)

	if !ok {
		return true
	}

	// Room: what the client may send covers a frame, or the rate, or a
	// quarter of the window's size, whichever is least, on the stream and
	// the connection. Held credit goes back at half a window, so a window
	// the handler keeps reading stays above a quarter of its size; a window
	// smaller than a frame, or a frame larger than the window, still has
	// room.
	frame := i64(d.limits.frame_payload_bytes)
	stream_room := max(1, min(frame, rate, receive.size / 4))
	connection_room := max(1, min(frame, rate, receive.connection_size / 4))
	// A client that asked for 100 (Continue) waits for it, which the
	// handler's first read sends: until then the body is not wanted.
	room :=
		!st.expects_continue &&
		receive.window >= stream_room &&
		receive.connection_window >= connection_room
	now := h2_driver_after(d, 0).at
	http.rate_tick(&st.rate, now, room)
	http.rate_pay(&st.rate, st.received - st.rate_received)
	st.rate_received = st.received
	if http.rate_failed(st.rate) {
		return false
	}

	if next := http.rate_next(st.rate, now); next != 0 {
		st.rate_check = h2_driver_after(d, time.Duration(next - now))
	}

	return true
}

h2_server_publish_stats :: proc(s: ^H2_Server) {
	open: u64
	for st in h2_server_slots(s) {
		if st != nil {
			open += 1
		}
	}

	intrinsics.atomic_store_explicit(&s._stats.streams_open, open, .Relaxed)
}

// The request's trailer section passed limits.header_list_bytes or
// limits.header_fields and the engine dropped it (the stream is half-closed):
// the same bound as the request head, so the same answer while it can be
// given, 431 in place of the handler's response, as HTTP/1.1 and HTTP/3
// answer. Once the response head left, the stream is reset with
// ENHANCE_YOUR_CALM, the code the engine uses for a section past its limits.
// The handler's reads fail with .Capacity either way.
h2_server_trailers_oversized :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	d := &s._driver
	st.input.end = true
	if st.head_sent {
		h2_input_discard(d, &st.input)
		st.oversized = true
		_ = http2.connection_reset(&d.engine, st.handle, .Enhance_Your_Calm)
		st.reset_sent = true
		st.reason = .Capacity
		h2_server_close(s, st, true)
		return
	}

	st.answer = 431
	h2_server_oversized(s, st)
}

// The request's body passed max_request_body_bytes (docs/configs.md 6.1):
// its reads return .Capacity and the DATA already queued is dropped. Before a
// response head left, h2_server_output answers 413 (st.answer when set: 431,
// 408) and resets with NO_ERROR; after, the stream is reset with CANCEL now.
// The caller sets st.reason after it when the cause is not .Capacity.
h2_server_oversized :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	d := &s._driver
	st.oversized = true
	st.reason = .Capacity
	h2_input_discard(d, &st.input)
	h2_server_mark(st)
	if st.head_sent {
		_ = http2.connection_reset(&d.engine, st.handle, .Cancel)
		st.reset_sent = true
		h2_server_close(s, st, true)
		return
	}

	// The handler's response, if it gave one, is never sent.
	h2_server_unanswer(st)
}
