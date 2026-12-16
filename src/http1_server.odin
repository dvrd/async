package async

// The HTTP/1.1 server facade: one connection's requests over a Stream, served
// one at a time on the connection's task. It reads and frames each request
// head, hands it to a handler, streams the request body to the handler on
// demand (Content-Length or chunked, with Expect: 100-continue), writes the
// handler's Exchange_Body as the response (Content-Length, chunked, or
// close-delimited for HTTP/1.0), keeps the connection alive between requests
// and hands it back after a 101.
//
// It follows Saba's HTTP/1 connection: request handling, writes, request
// preparation, reads, transfer budgets and windows, response queueing, the
// close and reuse rules and streamed bodies. Routing, request
// contexts, response content coding, observability and admission stay Saba's.
//
// Lifetime: begin the Stream (accept_tcp, accept_tls_begin/finish), then
// h1_server_begin on the Stream's task, and call h1_server_resume from every
// resume of that task after nothing else; it drives the Stream itself. The
// task's on_cancel returns h1_server_cancel. When h1_server_resume returns
// .Done the connection is finished: take an upgrade if one happened
// (h1_server_detach), close the Stream (stream_close or stream_abort, then
// drive it to stream_quiescent) and call h1_server_destroy, which never touches
// the Stream. Close it with stream_close: a response sent before the request
// body ended (a 413 to an upload) leaves the client sending, and stream_close
// reads out what still comes (up to 1 s) before the socket closes, so the
// client reads the whole response; stream_abort closes at once and may reset
// the connection, which can cost the client the response.

import "base:intrinsics"
import "core:mem"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:time"
import "budget"
import "http"
import v1 "http/v1"

// The longest request head accepted by default: 16 KiB, the HTTP/2 and
// HTTP/3 servers' default field-section bound, so a head that one protocol
// serves by default the others serve too (docs/configs.md).
H1_DEFAULT_HEAD_BYTES :: 16 * mem.Kilobyte
// The head buffer a connection starts with, and returns to between requests:
// a head that does not fit takes a buffer slot of max_head_bytes, so an idle
// connection holds a few KiB whatever the limit.
H1_HEAD_START_BYTES :: 2 * mem.Kilobyte
// The response head buffer a connection starts with, and returns to between
// requests; a longer head grows it to H1_OUT_BYTES for its request.
H1_OUT_START_BYTES :: 1 * mem.Kilobyte
// The longest response head, with the rest of a 100 Continue ahead of it.
H1_OUT_BYTES :: HTTP_MAX_HEADER_SIZE + len("HTTP/1.1 100 Continue\r\n\r\n")
// Room in the response head buffer for what the connection writes besides
// the handler's fields: the status line, Date, Connection and the framing
// field, with the rest of a 100 Continue ahead of them.
H1_OUT_FIXED_BYTES :: 256

#assert(H1_OUT_BYTES == http.MAX_HEADER_SIZE + len(v1.RESPONSE_CONTINUE))
#assert(H1_OUT_BYTES <= http.MAX_RECEIVED_HEADER_SIZE)
#assert(H1_HEAD_START_BYTES <= H1_DEFAULT_HEAD_BYTES)
// Every error answer, chunk line and terminal chunk fits the start buffer.
#assert(H1_OUT_START_BYTES >= H1_OUT_FIXED_BYTES)
#assert(H1_OUT_START_BYTES < H1_OUT_BYTES)
// Both start buffers share one request block (h1_head_open): the head's at
// its start, the response head's after it.
#assert(H1_HEAD_START_BYTES + H1_OUT_START_BYTES <= REQUEST_BLOCK_BYTES)
// A chunk's size line: at most 16 hex digits and its CRLF.
H1_CHUNK_LINE_BYTES :: 16 + len("\r\n")
// The last chunk of a chunked response, with the empty trailer section.
H1_LAST_CHUNK :: "0\r\n\r\n"
// The default head, body and write timeouts.
H1_DEFAULT_TIMEOUT :: 5 * time.Second
// The most bytes a request's arena holds by default (plan 148, 4.5): 16
// request blocks.
H1_DEFAULT_REQUEST_BYTES :: 64 * mem.Kilobyte
// The largest request_bytes: 1 GiB. Past it a configuration is refused, so
// the plan's sizes stay far from overflow.
H1_MAX_REQUEST_BYTES :: 1 << 30
// The blocks a request takes from a fixed pool before its head is read: the
// head block and its arena's first block (h1_head_open).
H1_HEAD_BLOCKS :: 2
// The minimum-rate rule's default (H1_Server_Config.min_transfer_rate): 500
// octets a second once a transfer was measured for its stall window, the
// HTTP/2 server's H2_DEFAULT_BODY_MIN_RATE.
H1_DEFAULT_MIN_TRANSFER_RATE :: 500
// The most of a request body the handler left unread that the connection
// reads and discards after the response to keep the connection
// (H1_Server_Config.max_drain_bytes): Go's maxPostHandlerReadBytes.
H1_DEFAULT_MAX_DRAIN_BYTES :: 256 * mem.Kilobyte
// H1_Server_Config.max_drain_bytes: never drain; a request body left unread
// closes the connection after the response.
H1_DRAIN_OFF :: -1

// The longest timeout a configuration may name.
H1_MAX_TIMEOUT :: 24 * time.Hour

// Steps one resume takes before it yields to other tasks.
H1_STEP_LIMIT :: 64

// Settings of one connection. Zero values select the defaults named.
H1_Server_Config :: struct {
	// The server's budget scope, the parent of everything the connection
	// charges (docs/configs.md section 2). Zero is unmanaged.
	scope:                              Budget_Scope,
	// With a managed scope: the connection opens a child scope with
	// connection_limits and, for each request, an operation scope under it with
	// request_limits, whose allocator is H1_Request.allocator. Zero limits open
	// no child: the connection charges scope, and a request the connection's
	// scope.
	connection_limits, request_limits: Budget_Limits,
	// A request head, leading empty lines included; above it a 431, or a 414
	// when the request line itself does not end within it (501 when that line
	// has no SP yet: a method longer than any the server implements, RFC 9112
	// section 3). Zero is
	// H1_DEFAULT_HEAD_BYTES; at most HTTP_MAX_RECEIVED_HEADER_SIZE (64 KiB),
	// for sites whose cookies outgrow the default. A chunked body's trailer
	// section is held to the same bound (431 above it).
	max_head_bytes:                     int,
	// Header fields of one request, at most HTTP_MAX_RECEIVED_HEADERS (256);
	// above it a 431, and h1_server_failure reports .Capacity with
	// .Header_Limit. Zero is HTTP_MAX_HEADERS (128). Trailer fields are held
	// to the same bound.
	max_headers:                        int,
	// The value of one request field, in octets, as Cowboy's
	// max_header_value_length: a longer one is answered 431. Zero leaves only
	// max_head_bytes to bound it; negative is .Invalid_Config.
	max_header_value_bytes:             int,
	// A request body, declared or chunked, at most HTTP_MAX_BODY_SIZE; above it
	// a 413. Zero is HTTP_DEFAULT_MAX_BODY_SIZE. A chunked body is also
	// bounded in chunks, as a deliberate limit on parsing work rather than
	// size: v1.CHUNK_COUNT_LIMIT (4096) chunks, plus one for every
	// v1.CHUNK_FAIR_SIZE (256) octets of data, so a body cut into one-octet
	// chunks to spend the server's time is refused (400) while ordinary
	// chunking never reaches the bound.
	max_request_body_bytes:             i64,
	// A request body the handler did not read to its end: once the response
	// was written, the connection reads and discards up to this many octets of
	// it to serve the next request, as Go's server does. A Content-Length body
	// with more left than this, a chunked body that does not end within it, a
	// client still waiting for a 100 Continue it was never sent, or a read
	// that stalls (body_timeout, min_transfer_rate) or fails closes the
	// connection after the response instead; the response says
	// Connection: close only when that was known before it was written. Zero
	// is H1_DEFAULT_MAX_DRAIN_BYTES; H1_DRAIN_OFF never drains; any other
	// negative value, or one over HTTP_MAX_BODY_SIZE, is .Invalid_Config.
	max_drain_bytes:                    i64,
	// Requests on one connection. Zero is no limit, as Go's net/http;
	// max_connection_duration still rotates a long-lived client. 1 disables
	// keep-alive.
	max_requests:                       int,
	// Between requests, until the first byte of the next head. Zero inherits
	// head_timeout.
	idle_timeout:                       time.Duration,
	// How long the connection serves requests from h1_server_begin, as
	// Envoy's max_connection_duration: past it the response in progress, or
	// the next one, carries Connection: close and the connection closes once
	// it was written; an idle connection closes at once. A request under way
	// is never cut for it. Zero is off; negative is .Invalid_Config.
	max_connection_duration:            time.Duration,
	// The whole of one head from its first byte; a head still incomplete then is
	// answered with a 408. Zero is H1_DEFAULT_TIMEOUT.
	head_timeout:                       time.Duration,
	// Stall windows for the request body and the response: how long the
	// connection waits on the peer without an octet moving. Zero is
	// H1_DEFAULT_TIMEOUT.
	body_timeout, write_timeout:        time.Duration,
	// Octets a second a request body and a response must each average once
	// measured for their stall window (body_timeout, write_timeout): a peer
	// that trickles is cut off once it falls behind, the body answered 408,
	// the response's connection closed. Only time the connection waits on the
	// peer is measured: for the body, while the handler reads and the octets
	// have not come; for the response, while the handler has octets queued and
	// the Stream takes none. A handler that is the slow side is never the
	// peer's fault. A request whose body, or a response that streams by
	// design (server-sent events, long polling to a client that reads slowly)
	// turns the rule off or sets its own rate with h1_request_body_min_rate
	// and h1_response_min_rate (request_body_min_rate, response_min_rate in
	// the unified server). Zero is H1_DEFAULT_MIN_TRANSFER_RATE; a negative
	// rate turns the rule off.
	min_transfer_rate:                  int,
	// Never send 100 Continue. The zero value sends it before the first body read
	// of a request that expects it, as Saba does.
	no_continue:                        bool,
	// Backs the connection's buffers, charged to the budget scopes when scope
	// is managed. Zero is context.allocator at h1_server_begin.
	allocator:                          mem.Allocator,
	// The pool the requests' arena takes its blocks from: the head's table
	// and path, which the connection frees when the request ends. The
	// worker's, when the connection's task stays on one worker (the unified
	// Server passes its own). nil gives the connection a pool of its own over
	// allocator, of REQUEST_BLOCK_BYTES blocks. The pool's owner thread is
	// the connection task's.
	blocks:                             ^Budget_Block_Pool,
	// The most bytes the requests' arena holds in blocks for one request
	// (its head's table and path): a head past it is answered 503 and the
	// connection closed. Zero is H1_DEFAULT_REQUEST_BYTES; less than
	// REQUEST_BLOCK_BYTES or more than H1_MAX_REQUEST_BYTES is invalid.
	request_bytes:                      int,
	// The pool a buffer takes a slot from when it outgrows its start region
	// of the head block: a head past H1_HEAD_START_BYTES, a response head
	// past H1_OUT_START_BYTES, a chunked body's staging. Its blocks must
	// hold h1_buffer_bytes(max_head_bytes). The worker's, as blocks (the
	// unified Server passes its own); an empty one refuses the buffer, which
	// is answered 503 (plan 148, 4.4). nil gives the connection a pool of its
	// own over allocator that keeps no spare.
	buffers:                            ^Budget_Block_Pool,
}

// A grown buffer's octets for max_head_bytes: the longest head, staging
// or response head, whichever is longest, in whole blocks' alignment.
h1_buffer_bytes :: proc(max_head_bytes: int) -> int {
	bytes := max(max_head_bytes, H1_OUT_BYTES)
	align := BUDGET_BLOCK_ALIGNMENT

	return (bytes + align - 1) &~ (align - 1)
}

// One request as the handler sees it. Strings borrow the connection's storage
// until the request ends (the handler returned .Done and its response was
// written).
H1_Request :: struct {
	// scheme is "https" on TLS, "http" otherwise. authority is the
	// absolute-form authority, or Host. path is the request-target's path and
	// query in origin-form, as received; an absolute-form target gives its
	// path and query alone ("/" when it has no path), as HTTP/2 and HTTP/3 do.
	method, scheme, authority, path: string,
	headers:                         []http.Header,
	// -1 for a chunked body, 0 for none.
	content_length:                  i64,
	// "HTTP/1.1" or "HTTP/1.0", or a later HTTP/1.x as the client sent it
	// (v1.Request_Head.version), which the connection serves as HTTP/1.1
	// (RFC 9110 section 2.5): only "HTTP/1.0" selects the 1.0 rules.
	version:                         string,
	// Expect: 100-continue; never for HTTP/1.0.
	expects_continue:                bool,
	// The Upgrade field's value when Connection lists "upgrade", "" otherwise;
	// never for HTTP/1.0, whose Upgrade field is ignored (RFC 9110 section 7.8).
	upgrade:                         string,
	// Free for the handler: its per-request state, zero for each request.
	user:                            rawptr,
	// The connection ended while the handler held the request: cancelled
	// (h1_server_cancel), failed, closed by the peer, or past the shutdown
	// deadline. The handler runs once more with both set; nothing it does
	// reaches the peer any more, and what it returns is ignored.
	closed, reset:                   bool,
}

// Called on the connection task when a head is decoded, and again on every
// resume until it returns .Done: after body bytes, after response bytes were
// written (exchange room), and after any wake of the task (h1_request_defer's
// completion, or a Deferred begun for h1_server_task(c)). If the connection
// ends before it returned .Done, it is called once more with request.closed.
// .Waiting: an h1_request_read returned .Pending, the
// exchange pushed back, or the handler waits for something that wakes the
// task. .Yield: call again in this resume (bounded). .Done: the handler is
// finished with the request; one that never responded gets a 500 (or the 400,
// 408 or 413 its body read failed with) and the connection closes. One
// resume may call it several times as the Stream makes progress, so the
// task's temp allocator (context.temp_allocator, freed after each resume)
// may span several of its steps: do not keep what it gave past the call.
H1_Handler :: #type proc(c: ^H1_Server, request: ^H1_Request, user: rawptr) -> Resume_Result

// A connection taken out of HTTP/1 by a 101: the Stream, and the bytes already
// read past the request. prefetched is owned by the connection (or the client
// exchange) until its destroy.
H1_Upgrade :: struct {
	stream:     ^Stream,
	prefetched: []u8,
}

H1_Server_Stats :: struct {
	// Request heads decoded; bytes read from and written to the Stream.
	requests, bytes_received, bytes_sent: u64,
	// Times the connection found its fixed request pool empty and waited,
	// reading nothing, until a block came back (h1_head_starved): one per
	// wait, however often it was woken before two blocks were free.
	starved:                              u64,
}

// One server connection. Never copy or move it after h1_server_begin.
H1_Server :: struct {
	_self:          ^H1_Server,
	_runtime:       ^Runtime,
	_task:          ^Task,
	_stream:        ^Stream,
	_config:        H1_Server_Config,
	_handler:       H1_Handler,
	_user:          rawptr,
	_tree:          budget.Scope_Tree,
	// The connection's storage and the backing of every request scope.
	_allocator:     mem.Allocator,
	_backing:       mem.Allocator,
	_phase:         H1_Server_Phase,
	// Request heads: [_at, _used) is unread; the request's strings borrow it.
	// H1_HEAD_START_BYTES from a request's first octet, a slot of _buffers
	// of max_head_bytes for a head that does not fit; none while the
	// connection waits between requests with nothing unread (h1_head_open).
	_input:         []u8,
	_at, _used:     int,
	// Chunked body bytes read past the head, possibly with the next request:
	// max_head_bytes, a slot of _buffers taken at a chunked body's first
	// read from the Stream and given back with its request.
	_staging:       []u8,
	_staged_at:     int,
	_staged_used:   int,
	// The response head, chunk framing, and the error answers:
	// H1_OUT_START_BYTES, taken with _input, H1_OUT_BYTES of a slot of
	// _buffers for a longer head.
	_out:           []u8,
	_out_at:        int,
	_out_used:      int,
	// The request block both start buffers come from, from _blocks: taken
	// when a request is about to be read, given back zeroed when the
	// connection waits for the next one with nothing unread.
	_head_block:    [^]u8,
	// A fixed pool's: the request arena's first block, taken with
	// _head_block and seeded into the arena when the head is read
	// (h1_request_seed), so a head read never finds the pool empty.
	_seed_block:    [^]u8,
	// A fixed pool's queue entry while the connection waits for its blocks,
	// and whether it is waiting (one starved count per wait).
	_waiter:        budget.Block_Waiter,
	_starving:      bool,
	// When the connection's scope is managed (_head_managed), _head_lease
	// charges it _head_charged octets: the start buffers that are the
	// block's or will be (h1_head_need), for the connection's life, as their
	// allocation at begin did, so taking the block needs nothing of a full
	// scope. A start buffer that grew past its start size is charged by its
	// allocation instead, never both. _head_uncounted is what of the held
	// block the lease charges and the pool's gauge therefore leaves out, so
	// memory_limit sees each octet once (server_connection_h2's rule).
	_head_managed:  bool,
	_head_lease:    budget.Lease,
	_head_charged:  int,
	_head_uncounted: int,
	// How far into the block's input and output regions anything was
	// written since it was taken (h1_in_mark, h1_out_mark): what its give
	// back zeroes.
	_head_in_seen:  int,
	_head_out_seen: int,
	_request:       H1_Request,
	_headers:       []http.Header,
	// The request's strings, copied out of the start buffers when an
	// upgraded connection gave them back (h1_server_release_buffers).
	_kept:          []u8,
	// h1_request_storage_allocator's state, under _request_mu: from any
	// thread, so
	// the first callers race to open it. _request_live while a request is
	// in progress; the allocator once opened; why opening it was refused.
	_request_mu:        sync.Mutex,
	_request_live:      bool,
	_request_allocator: mem.Allocator,
	_request_refusal:   budget.Scope_Error,
	// The requests' storage: cleared when a request ends, its blocks back in
	// the pool, or, with request_limits, opened on each request's scope and
	// destroyed with it (_arena_per_request).
	_arena:         budget.Arena,
	_arena_per_request: bool,
	// _arena's pool: config.blocks, or _own_blocks.
	_blocks:        ^budget.Block_Pool,
	_own_blocks:    budget.Block_Pool,
	// The grown buffers' pool: config.buffers, or _own_buffers. A fixed
	// pool's slot is charged, when the scope is managed, by _buffer_lease:
	// _buffer_charged octets, the lengths of the slots held, which the
	// pool's gauge leaves out as the head block's lease does. _own_buffers
	// takes its slots from the connection's allocator, which charges them.
	_buffers:       ^budget.Block_Pool,
	_own_buffers:   budget.Block_Pool,
	_buffer_lease:  budget.Lease,
	_buffer_charged: int,
	// Request body.
	_framing:       H1_Body_Framing,
	_remaining:     u64,
	// A chunked body's decoder, with its 1 KiB chunk-line buffer: from the
	// request's arena, which frees it with the request.
	_chunk:         ^v1.Chunk_Decoder,
	_body_done:     bool,
	_body_error:    Error,
	_body_status:   http.HTTP_Status,
	_continue:      bool,
	_continue_sent: int,
	// A 100 Continue the Stream refused, and its wait (write_timeout).
	_continue_blocked: bool,
	_continue_wait: H1_Transfer,
	// The client waits for a 100 Continue before its body: no body octet came
	// with the head or since.
	_awaiting:      bool,
	// Octets of an unread body read and discarded after the response.
	_drained:       i64,
	_read:          H1_Transfer,
	// h1_request_body_min_rate and h1_response_min_rate for this request: zero
	// takes min_transfer_rate, a negative rate turns the rule off.
	_read_rate:     int,
	_write_rate:    int,
	// Handler and response.
	_handler_done:  bool,
	_want_read:     bool,
	_keep_alive:    bool,
	_close_after:   bool,
	_responded:     bool,
	_response_done: bool,
	_exchange:      ^Exchange_Body,
	// The response is the head and body in _out (h1_respond_bytes): it has
	// no exchange and is done once _out is written.
	_inline:        bool,
	_body_allowed:  bool,
	_chunked:       bool,
	_terminal:      bool,
	_view:          []u8,
	_view_at:       int,
	_write:         H1_Transfer,
	// h1_response_deadline for this request; zero when none.
	_deadline:      Deadline,
	// Bytes of a next request arrived while the handler held this one: they
	// stay buffered and the peer is no longer watched for leaving.
	_watch_off:     bool,
	// Connection.
	_requests:      int,
	_idle:          Deadline,
	_head:          Deadline,
	// When max_connection_duration ends the connection; zero when off.
	_aged_at:       Deadline,
	_upgraded:      bool,
	_taken:         bool,
	_prefetched:    []u8,
	// h1_server_shutdown, from any thread: the call that claims _stopping
	// stores the deadline, then raises the flag.
	_stopping:      bool,
	_shutdown:      bool,
	_stop_at:       i64,
	_stop_epoch:    u64,
	// h1_server_cancel, or the shutdown deadline, aborted the Stream.
	_aborted:       bool,
	// The request's Deferred (h1_request_defer), ended with the request.
	_deferred:      Deferred,
	_deferred_on:   bool,
	// Why the connection ended: the first Error, its HTTP detail and the
	// budget's refusal behind a .Capacity (h1_server_failure).
	_error:         Error,
	_failure:       http.Error,
	_budget_failure: budget.Scope_Error,
	_stats:         H1_Server_Stats,
	// Last, so the release zeroes the record before it and leaves the gate
	// closed for a call still on its way in (any_thread_zero).
	_gate:          Any_Thread_Gate,
}

H1_Server_Phase :: enum u8 {
	Empty,
	// Reading a request head (idle when nothing is buffered).
	Head,
	// A request is in progress: the handler runs and its response is written.
	Request,
	// Writing an error answer; the connection closes after it.
	Answer,
	// Writing a 101; the connection leaves HTTP/1 after it.
	Upgrade,
	Closed,
}

H1_Body_Framing :: enum u8 {
	None,
	Length,
	Chunked,
}

// A request body or a response, measured only while the connection has
// yielded to wait on the peer for it: the wait fails once it lasted the stall
// window without an octet, or once the transfer fell a stall window behind the
// minimum rate. Both are measured on the transfer's http.Rate_Account (its
// grace is the stall window): each wait is charged when the connection runs
// again, at most one tick of it however late that is (http.RATE_TICK), and a
// wait wakes at least every tick, so a connection the host did not run for a
// while is charged one tick, not the time it lost.
H1_Transfer :: struct {
	stall:    time.Duration,
	account:  http.Rate_Account,
	// account.charged at the last octet: what was charged since is the time
	// waited without one.
	moved:    time.Duration,
	// When the current wait ends: the next tick, or the moment it fails if
	// that is sooner.
	deadline: Deadline,
}

// Begins serving the connection on stream, which must be open and driven by
// task (the running task). handler is called on task. The connection keeps
// stream until h1_server_resume returns .Done and never closes it.
h1_server_begin :: proc(
	c: ^H1_Server,
	task: ^Task,
	stream: ^Stream,
	config: H1_Server_Config,
	handler: H1_Handler,
	user: rawptr,
) -> Error {
	if c == nil || task == nil || task.runtime == nil || handler == nil {
		return General_Error.Invalid_Config
	}

	if c._self != nil {
		return General_Error.Already_Initialized
	}

	if !stream_valid(stream) || stream._handed {
		return .Not_Initialized
	}

	if stream._phase != .Open {
		return stream_phase_error(stream)
	}

	resolved, valid := h1_server_config(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	candidate := H1_Server {
		_runtime = task.runtime,
		_task    = task,
		_stream  = stream,
		_config  = resolved,
		_handler = handler,
		_user    = user,
		_backing = resolved.allocator,
	}

	if failure := h1_server_open_connection(
		&candidate._tree,
		resolved.scope,
		resolved.connection_limits,
	);
	   failure != .None {
		c^ = { _error = budget_failure(failure), _budget_failure = failure }
		return c._error
	}

	allocator, allocation := budget.scope_tree_connection_allocator(
		&candidate._tree,
		candidate._backing,
	)

	if allocation != nil {
		budget.scope_tree_close(&candidate._tree)
		c^ = {
			_error = budget_allocator_failure(allocation),
			_budget_failure = allocation.(budget.Scope_Error) or_else .None,
		}

		return c._error
	}

	candidate._allocator = allocator

	candidate._head_managed = budget.managed(candidate._tree.connection)

	if refused := h1_head_charge(&candidate, h1_head_need(&candidate)); refused != .None {
		h1_server_free(&candidate)
		c^ = { _error = budget_failure(refused), _budget_failure = refused }
		return c._error
	}

	c^ = candidate
	c._self = c
	if error := h1_arena_begin(c); error != nil {
		failure := budget_allocator_failure(error)
		h1_server_free(c)
		c^ = { _error = failure, _budget_failure = error.(budget.Scope_Error) or_else .None }
		return failure
	}

	c._phase = .Head
	c._idle = deadline_after(c._runtime, resolved.idle_timeout)
	if resolved.max_connection_duration > 0 {
		c._aged_at = deadline_after(c._runtime, resolved.max_connection_duration)
	}

	return {}
}

// Serves the connection: call it from every resume of the connection task, and
// return what it returns. It drives the Stream (stream_drive) and arms the
// Stream's waits itself. .Done when the connection is finished: closed by
// either side, failed, past max_requests, shut down, or upgraded by a 101.
h1_server_resume :: proc(c: ^H1_Server) -> Resume_Result {
	if !h1_server_valid(c) || c._phase == .Closed {
		return .Done
	}

	if !owner_resume(c._task, "h1_server_resume") {
		return .Done
	}

	if error := stream_drive(c._stream); error != nil {
		return h1_server_fail(c, error)
	}

	for _ in 0 ..< H1_STEP_LIMIT {
		// Checked before every step, since a resume steps on while the
		// Stream makes progress.
		if h1_server_stop_passed(c) {
			// The shutdown deadline passed with the request still open.
			h1_server_record(c, .Deadline_Exceeded, .Deadline_Failed)
			h1_server_abort(c)
			return .Done
		}

		result: Resume_Result
		more: bool

		switch c._phase {
		case .Empty, .Closed:
			return .Done
		case .Head:
			result, more = h1_head_step(c)
		case .Request:
			result, more = h1_request_step(c)
		case .Answer, .Upgrade:
			result, more = h1_final_step(c)
		}

		if !more {
			return result
		}
	}

	return .Yield
}

// Reads de-chunked request body bytes into buffer. The first read of a request
// that expects 100-continue sends it, unless a response was already committed.
// .Pending: return .Waiting from the handler; the connection waits for the
// Stream. .EOF: the body ended. A framing failure is {.Network_Error,
// Protocol_Failed}, a body over its limit .Capacity (h1_server_failure says
// which) and a stall .Deadline_Exceeded; if the handler then finishes without
// responding, the connection answers 400, 413 or 408 and closes. Once the
// connection ended (the handler's last call) .Handle_Closed.
h1_request_read :: proc(c: ^H1_Server, buffer: []u8) -> (int, Error) {
	if !h1_server_valid(c) {
		return 0, .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return 0, error
	}

	if c._phase != .Request {
		return 0, .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	if c._body_error != nil {
		return 0, c._body_error
	}

	if c._body_done {
		return 0, .EOF
	}

	if len(buffer) == 0 {
		return 0, {}
	}

	if c._continue {
		if c._responded {
			c._continue = false
		} else if error := h1_continue_write(c); error != nil {
			return 0, error
		}
	}

	// A wait the connection yielded for ends here; the read comes first, and
	// only a read that finds nothing is held to the stall window and the
	// rate, so octets that arrived are never answered with a timeout.
	h1_transfer_resume(c, &c._read)

	switch c._framing {
	case .None:
		c._body_done = true
		return 0, .EOF
	case .Length:
		want := int(min(u64(len(buffer)), c._remaining))
		n: int
		if c._at < c._used {
			n = copy(buffer[:want], c._input[c._at:c._used])
			c._at += n
		} else {
			count, error := h1_body_read(c, buffer[:want])

			if error != nil {
				return 0, error
			}

			n = count
		}

		c._remaining -= u64(n)
		if c._remaining == 0 {
			c._body_done = true
		}

		return n, {}
	case .Chunked:
		for {
			source: []u8
			from_input := c._at < c._used

			if from_input {
				source = c._input[c._at:c._used]
			} else {
				if c._staged_at == c._staged_used {
					if c._staging == nil {
						if error := h1_staging_open(c); error != nil {
							return 0, error
						}
					}

					count, error := h1_body_read(c, c._staging)

					if error != nil {
						return 0, error
					}

					c._staged_at, c._staged_used = 0, count
				}

				source = c._staging[c._staged_at:c._staged_used]
			}

			if len(source) == 0 {
				return 0, h1_read_pending(c)
			}

			consumed, written, done, failure := v1.chunk_decoder_feed(c._chunk, source, buffer)

			if from_input {
				c._at += consumed
			} else {
				c._staged_at += consumed
			}

			if failure != nil {
				if failure == .Body_Oversized {
					return 0, h1_body_fail(c, .Capacity, .Content_Too_Large, failure)
				}

				if c._chunk.trailers_oversized {
					// Trailers past the head's bounds, as an oversized head:
					// 431 (RFC 6585 section 5), as Envoy answers.
					return 0, h1_body_fail(c, .Capacity, .Request_Header_Fields_Too_Large, failure)
				}

				return 0, h1_body_fail(c, protocol_failed(), .Bad_Request, failure)
			}

			if done {
				c._body_done = true
			}

			if written > 0 {
				return written, {}
			}

			if done {
				return 0, .EOF
			}
		}
	}

	return 0, internal_fault()
}

// Commits x, whose head the handler set with exchange_respond, as the
// response, and writes it as the handler produces it: Content-Length when
// known, chunked otherwise, close-delimited for HTTP/1.0; no body for HEAD,
// 204 and 304. An HTTP/1.0 request that asked for keep-alive keeps the
// connection, answered with Connection: keep-alive, when the response's end
// is known: a length, HEAD, 204 or 304. The connection drains x and calls
// exchange_complete on it; x stays where it is, and the caller's, until the
// handler is called next or h1_server_resume returns .Done. A request body
// the handler did not read to its end is drained after the response when it
// fits max_drain_bytes, and closes the connection otherwise. A second
// response, or a response whose head was not committed (exchange_respond), is
// .Wrong_Phase; a head longer than http.MAX_HEADER_SIZE octets with its
// status line and framing fields .Capacity; any other head the encoder
// refuses .Invalid_Config. A head past H1_OUT_START_BYTES takes room for the
// longest head from the connection's allocator: .Capacity when its budget
// refuses, the allocator's mem.Allocator_Error when it fails.
h1_respond :: proc(c: ^H1_Server, x: ^Exchange_Body) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if x == nil {
		return General_Error.Invalid_Config
	}

	if c._phase != .Request || c._responded {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	head, committed := exchange_head(x)

	if !committed {
		return .Wrong_Phase
	}

	if refused := h1_out_room(c, head.headers); refused != nil {
		return refused
	}

	n, close, error := h1_head_encode(c, head)

	assert(error != HTTP_Error.Destination_Undersized)
	if error != nil {
		return error
	}

	h1_head_commit(c, head, n, close)
	c._exchange = x

	return {}
}

// Answers the request with status, headers and body written into the
// connection's response buffer, when they fit in it as it is: no exchange,
// nothing allocated, and the response done once the buffer is written. A
// HEAD request, and a status without a body, get the head with
// Content-Length len(body) and no body. fitted is false when they do not fit
// (H1_OUT_START_BYTES between requests, the head counted as h1_respond
// writes it), and nothing was done: answer with h1_respond. A status below
// 200, or a head h1_respond's exchange would refuse (exchange_respond), is
// .Invalid_Config; otherwise as h1_respond.
h1_respond_bytes :: proc(
	c: ^H1_Server,
	status: int,
	headers: []http.Header,
	body: []u8,
) -> (
	fitted: bool,
	error: Error,
) {
	if !h1_server_valid(c) {
		return false, .Not_Initialized
	}

	if error = task_check(c._task); error != nil {
		return false, error
	}

	if c._phase != .Request || c._responded {
		return false, .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	head := http.Response_Head {
		status         = status,
		headers        = headers,
		content_length = i64(len(body)),
	}

	// The rules exchange_respond holds a head to.
	if status < 200 || http.response_head_validate(head, upgrade = status == 426) != nil {
		return false, General_Error.Invalid_Config
	}

	send := len(body) if http.response_body_allowed(status, c._request.method) else 0

	if h1_out_bound(headers) + send > len(c._out) {
		return false, nil
	}

	n, close, failure := h1_head_encode(c, head)

	if failure == HTTP_Error.Destination_Undersized {
		return false, nil
	}

	if failure != nil {
		return false, failure
	}

	at := len(h1_continue_rest(c)) + n

	if at + send > len(c._out) {
		return false, nil
	}

	copy(c._out[at:], body[:send])
	h1_head_commit(c, head, n + send, close)
	c._inline = true

	return true, nil
}

// Encodes the response head for head into c._out, behind the rest of a 100
// Continue (h1_continue_rest), and returns its length and whether the
// connection closes after the response. .Capacity for a head past the wire
// bound, .Invalid_Config for one the encoder refuses, .Destination_Undersized
// when c._out has no room for it.
h1_head_encode :: proc(
	c: ^H1_Server,
	head: http.Response_Head,
) -> (
	n: int,
	close: bool,
	error: Error,
) {
	request := &c._request
	legacy := request.version == v1.HTTP_VERSION_1_0
	// HTTP/1.0 has no chunked framing: a body of unknown length ends with
	// the close. One that kept the connection (Connection: keep-alive) keeps
	// it only when the response's end is known: a length, or no body.
	unframed :=
		legacy &&
		head.content_length < 0 &&
		http.response_body_allowed(head.status, request.method)
	close = !h1_server_reusable(c) || unframed || !c._body_done && !h1_drain_allowed(c)
	method := http.Method.HEAD if request.method == "HEAD" else .GET
	profile := v1.Response_Profile.Close if close else .Keep_Alive
	failure: http.Error

	interim := h1_continue_rest(c)
	date_buffer: [http.DATE_LENGTH]u8
	date := server_date(date_buffer[:])

	if unframed {
		// No chunked framing for HTTP/1.0: the close ends the body.
		n, failure = v1.response_head_encode_profile(
			c._out[len(interim):],
			head,
			.Close,
			method,
			date = date,
		)
	} else {
		n, failure = v1.response_stream_head_encode(
			c._out[len(interim):],
			head,
			profile,
			method,
			date = date,
		)
	}

	// The handler's head: its answer, not the connection's end. A valid head
	// past the wire bound (its status line and framing fields count) is a
	// bound reached.
	switch failure {
	case nil:
		return n, close, nil
	case .Header_Oversized:
		return 0, close, .Capacity
	case .Destination_Undersized:
		return 0, close, HTTP_Error.Destination_Undersized
	}

	return 0, close, General_Error.Invalid_Config
}

// Commits a response whose head h1_head_encode wrote: its n octets (and
// whatever follows them in c._out) go out after the rest of a 100 Continue.
h1_head_commit :: proc(c: ^H1_Server, head: http.Response_Head, n: int, close: bool) {
	request := &c._request
	legacy := request.version == v1.HTTP_VERSION_1_0
	length := n + h1_continue_settle(c, h1_continue_rest(c))
	c._body_allowed = http.response_body_allowed(head.status, request.method)
	c._chunked = c._body_allowed && head.content_length < 0 && !legacy
	c._close_after = close
	h1_out_mark(c)
	c._out_at, c._out_used = 0, length
	c._responded = true
	h1_transfer_begin(&c._write, c._config.write_timeout)
}

// Gives up the response committed with h1_respond, from the handler, before
// it returns .Done: the connection stops using x and its body at once and
// closes after the call; the peer sees the response cut short. .Wrong_Phase
// when no response is committed or it is already complete.
h1_respond_abandon :: proc(c: ^H1_Server) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if c._phase != .Request || !c._responded || c._response_done || c._exchange == nil {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	c._exchange = nil
	// The view borrows the exchange's chunk.
	c._view, c._view_at = nil, 0
	h1_out_mark(c)
	c._out_at, c._out_used = 0, 0

	return {}
}

// Sets the minimum average rate this request's body must keep, in octets a
// second (H1_Server_Config.min_transfer_rate): a negative rate turns the rule
// off for this request, zero restores the connection's. For a body that
// streams by design, such as one whose client waits for the response between
// messages. .Wrong_Phase outside a request, .Handle_Closed once the connection
// ended.
h1_request_body_min_rate :: proc(c: ^H1_Server, rate: int) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if c._phase != .Request {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	c._read_rate = rate

	return {}
}

// Sets the minimum average rate this request's response must keep while the
// Stream takes none of what the handler queued (H1_Server_Config.
// min_transfer_rate): a negative rate turns the rule off for it, zero
// restores the connection's. For a response that streams by design to a
// client that may read slowly: server-sent events, long polling. The stall
// window (write_timeout) still applies. Call it before or after h1_respond.
// .Wrong_Phase outside a request, .Handle_Closed once the connection ended.
h1_response_min_rate :: proc(c: ^H1_Server, rate: int) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if c._phase != .Request {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	c._write_rate = rate

	return {}
}

// Sets the deadline by which this request's response must be done, as Go's
// http.ResponseController.SetWriteDeadline and h2_response_deadline: at
// deadline a request the handler has not answered yet gets 503 Service
// Unavailable and the connection closes; one whose response began is cut off
// (the Stream aborted). Either way the handler runs once more with
// request.closed and request.reset, and h1_server_failure says
// .Deadline_Exceeded. Zero: no deadline, for server-sent events or a long
// poll. A later call replaces it. .Wrong_Phase outside a request,
// .Handle_Closed once the connection ended, .Invalid_Config for a deadline of
// another runtime.
h1_response_deadline :: proc(c: ^H1_Server, deadline: Deadline) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if c._phase != .Request {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	if deadline != {} && !deadline_valid(c._runtime, deadline) {
		return General_Error.Invalid_Config
	}

	c._deadline = deadline

	return {}
}

// Answers the request with 101 Switching Protocols and headers, which name the
// protocol in Upgrade (the Upgrade response profile). The request must have
// asked to upgrade and its body must have been read to its end. Once the 101
// is written h1_server_resume returns .Done and h1_server_detach hands
// the Stream back; the handler is not called again.
h1_respond_upgrade :: proc(c: ^H1_Server, headers: []http.Header) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if c._phase != .Request || c._responded {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	if c._request.upgrade == "" || !c._body_done {
		return .Wrong_Phase
	}

	if refused := h1_out_room(c, headers); refused != nil {
		return refused
	}

	interim := h1_continue_rest(c)
	n, failure := v1.response_head_encode_profile(
		c._out[len(interim):],
		{ status = 101, headers = headers, content_length = -1 },
		.Upgrade,
	)

	assert(failure != .Destination_Undersized)
	if failure != nil {
		return General_Error.Invalid_Config
	}

	n += h1_continue_settle(c, interim)
	h1_out_mark(c)
	c._out_at, c._out_used = 0, n
	c._responded = true
	c._phase = .Upgrade
	h1_transfer_begin(&c._write, c._config.write_timeout)

	return {}
}

// The Stream and the bytes read past the upgraded request, once
// h1_server_resume returned .Done after a 101; false otherwise, and after the
// first call.
h1_server_detach :: proc(c: ^H1_Server) -> (H1_Upgrade, bool) {
	if !h1_server_valid(c) || !c._upgraded || c._taken {
		return {}, false
	}

	if !owner_or_idle(c._task, "h1_server_detach") {
		return {}, false
	}

	c._taken = true

	return { stream = c._stream, prefetched = c._prefetched }, true
}

// Asks the connection to finish: from any thread. An idle connection closes at
// its next resume; one with a request in progress finishes it and closes
// after its response. If the request is still open at deadline, the
// connection ends it as h1_server_cancel does: the handler runs once more with
// request.closed and request.reset, the Stream is aborted, and h1_server_resume
// returns .Done (drive the Stream to stream_quiescent before destroying it).
// Zero: no deadline; the request's own timeouts bound it. The first call's
// deadline stands.
h1_server_shutdown :: proc(c: ^H1_Server, deadline: Deadline) {
	if c == nil || !any_thread_enter(&c._gate) {
		return
	}

	defer any_thread_leave(&c._gate)
	if c._self != c {
		return
	}

	if _, claimed := sync.atomic_compare_exchange_strong(&c._stopping, false, true); claimed {
		sync.atomic_store(&c._stop_at, deadline.at)
		sync.atomic_store(&c._stop_epoch, deadline.epoch)
		sync.atomic_store(&c._shutdown, true)
	}

	// A record that was never begun has no task to wake. The flag still stands.
	if c._runtime != nil {
		_ = wake(c._runtime, c._task)
	}
}

// The task's on_cancel: ends the connection at once. A handler that holds a
// request runs once more with request.closed and request.reset; the Stream is
// aborted and driven until it is quiescent, as h2_server_cancel does. Return
// its result from on_cancel, then call h1_server_destroy and stream_destroy. A
// Stream an upgrade handed on (h1_server_detach) is its new owner's and is
// left alone.
h1_server_cancel :: proc(c: ^H1_Server) -> Resume_Result {
	if !h1_server_valid(c) {
		return .Done
	}

	if !owner_resume(c._task, "h1_server_cancel") {
		return .Done
	}

	if c._taken {
		_ = h1_server_close(c)
		return .Done
	}

	h1_server_abort(c)

	return stream_teardown(c._stream)
}

// A producer for work on another thread that answers this request: the
// request's one Deferred, begun on the connection task at the first call. Hand
// the producer to the worker; its deferred_producer_complete wakes the connection,
// which calls the handler again, and the handler answers there. Each call
// returns a new producer; release each with deferred_producer_release. The
// Deferred ends with the request: a later completion wakes nothing. .Handle_Closed
// once the connection ended.
h1_request_defer :: proc(c: ^H1_Server) -> (Deferred_Producer, Error) {
	if !h1_server_valid(c) {
		return {}, .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return {}, error
	}

	if c._phase != .Request {
		return {}, .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	if !c._deferred_on {
		if begun := deferred_begin(&c._deferred, c._runtime, c._task); begun != nil {
			return {}, begun
		}

		c._deferred_on = true
	}

	return deferred_producer(&c._deferred)
}

// The connection's task, for a Deferred or anything else that wakes it.
h1_server_task :: proc(c: ^H1_Server) -> ^Task {
	if !h1_server_valid(c) {
		return nil
	}

	return c._task
}

// Why the connection ended (docs/errors.md, section 2), its most specific
// cause: the budget's refusal (Budget_Scope_Error), the framing or limit
// error (HTTP_Error), else its first Error (the Stream's, .Deadline_Exceeded for a
// deadline). nil while nothing ended it; valid until h1_server_destroy, after
// a failed begin too. A handler's own bad answer is returned by h1_respond,
// not recorded here.
h1_server_failure :: proc(c: ^H1_Server) -> Error {
	if c == nil {
		return nil
	}

	if !owner_or_idle(c._task, "h1_server_failure") {
		return nil
	}

	return h1_failure_cause(c._error, c._failure, .None, c._budget_failure)
}

// The connection's counters. Safe from any thread, as h2_server_stats: the
// task adds to them atomically, and h1_server_destroy waits for a read in
// progress before it zeroes them. Zero after h1_server_destroy.
h1_server_stats :: proc(c: ^H1_Server) -> H1_Server_Stats {
	if c == nil || !any_thread_enter(&c._gate) {
		return {}
	}

	defer any_thread_leave(&c._gate)
	if c._self != c {
		return {}
	}

	return {
		requests = intrinsics.atomic_load_explicit(&c._stats.requests, .Relaxed),
		bytes_received = intrinsics.atomic_load_explicit(&c._stats.bytes_received, .Relaxed),
		bytes_sent = intrinsics.atomic_load_explicit(&c._stats.bytes_sent, .Relaxed),
		starved = intrinsics.atomic_load_explicit(&c._stats.starved, .Relaxed),
	}
}

// Releases what the connection owns, prefetched bytes included, and zeroes it.
// Call it after h1_server_resume returned .Done (or after a failed begin: then
// it does nothing). It never touches the Stream.
h1_server_destroy :: proc(c: ^H1_Server) {
	if c == nil || c._self != c {
		return
	}

	if !owner_or_idle(c._task, "h1_server_destroy") {
		return
	}

	any_thread_close(&c._gate)
	h1_request_release(c)
	h1_server_free(c)
	any_thread_zero(c, offset_of(H1_Server, _gate))
}

h1_server_valid :: proc(c: ^H1_Server) -> bool {
	return c != nil && c._self == c
}

// Whether a connection that has served served requests may take another
// under max_requests (zero is no limit).
h1_server_more_requests :: proc(max_requests, served: int) -> bool {
	return max_requests == 0 || served < max_requests
}

// Fills the defaults of a configuration and checks its bounds.
h1_server_config :: proc(config: H1_Server_Config) -> (H1_Server_Config, bool) {
	result := config

	if result.max_head_bytes == 0 {
		result.max_head_bytes = H1_DEFAULT_HEAD_BYTES
	}

	if result.max_headers == 0 {
		result.max_headers = http.MAX_HEADERS
	}

	if result.max_request_body_bytes == 0 {
		result.max_request_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	}

	if result.request_bytes == 0 {
		result.request_bytes = H1_DEFAULT_REQUEST_BYTES
	}

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	if result.head_timeout == 0 {
		result.head_timeout = H1_DEFAULT_TIMEOUT
	}

	if result.idle_timeout == 0 {
		result.idle_timeout = result.head_timeout
	}

	if result.body_timeout == 0 {
		result.body_timeout = H1_DEFAULT_TIMEOUT
	}

	if result.write_timeout == 0 {
		result.write_timeout = H1_DEFAULT_TIMEOUT
	}

	if result.min_transfer_rate == 0 {
		result.min_transfer_rate = H1_DEFAULT_MIN_TRANSFER_RATE
	}

	if result.max_drain_bytes == 0 {
		result.max_drain_bytes = H1_DEFAULT_MAX_DRAIN_BYTES
	}

	valid :=
		result.max_head_bytes > 0 &&
		result.max_head_bytes <= http.MAX_RECEIVED_HEADER_SIZE &&
		result.max_headers > 0 &&
		result.max_headers <= http.MAX_RECEIVED_HEADERS &&
		result.max_header_value_bytes >= 0 &&
		result.max_request_body_bytes > 0 &&
		result.max_request_body_bytes <= http.MAX_BODY_SIZE &&
		result.max_requests >= 0 &&
		result.request_bytes >= REQUEST_BLOCK_BYTES &&
		result.request_bytes <= H1_MAX_REQUEST_BYTES &&
		(result.buffers == nil ||
				result.buffers.block_bytes >= h1_buffer_bytes(result.max_head_bytes)) &&
		result.max_connection_duration >= 0 &&
		(result.max_drain_bytes == H1_DRAIN_OFF ||
				result.max_drain_bytes > 0 && result.max_drain_bytes <= http.MAX_BODY_SIZE)

	for timeout in (
		[4]time.Duration{
			result.idle_timeout,
			result.head_timeout,
			result.body_timeout,
			result.write_timeout,
		}

	) {
		valid = valid && timeout > 0 && timeout <= H1_MAX_TIMEOUT
	}

	return result, valid
}

// One step of reading a request head. more: the loop goes on.
h1_head_step :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	if cause := h1_head_acquire(c); cause != nil {
		if cause == budget.Allocator_Error.Exhausted {
			return h1_head_starved(c)
		}

		return h1_server_fail(c, budget_allocator_failure(cause)), false
	}

	raw := string(c._input[:c._used])

	if length := v1.request_head_length(raw); length >= 0 {
		h1_request_begin(c, length)
		return .Yield, true
	}

	// A request line is answered as soon as its CRLF arrives when it alone
	// cannot be served (RFC 9112 section 2.2): a scanner that sends one line
	// and stays silent does not hold the connection until head_timeout.
	started := raw[v1.request_leading_empty(raw):]

	if end := strings.index(started, v1.CRLF); end >= 0 {
		probe: v1.Request_Head
		if status := v1.request_line_decode(started[:end], &probe); status != .None {
			h1_answer(c, status, protocol_failed(), http.HTTP_Error.Invalid_Header)
			return .Yield, true
		}
	}

	// Empty lines before a request line are ignored (RFC 9112 section 2.2), so
	// they leave the connection waiting idle: head_timeout starts with the
	// first octet of a request line, not with a stray CRLF.
	idle := h1_head_not_started(raw)

	if idle && (sync.atomic_load(&c._shutdown) || h1_server_aged(c)) {
		return h1_server_close(c), false
	}

	if c._used == len(c._input) && len(c._input) < c._config.max_head_bytes {
		size := c._config.max_head_bytes

		if cause, failure, refusal := h1_buffer_resize(c, &c._input, size, c._used); cause != nil {
			if c._budget_failure == .None {
				c._budget_failure = refusal
			}

			h1_answer(c, .Service_Unavailable, failure, cause)
			return .Yield, true
		}
	}

	if c._used == len(c._input) {
		// A request line that does not end within the limit is a target longer
		// than the server parses (RFC 9112 section 3): 414, or 501 for a
		// method that long. Fields that overflow it are 431.
		line := raw[v1.request_leading_empty(raw):]
		status := http.HTTP_Status.Request_Header_Fields_Too_Large

		if len(line) > 0 && !strings.contains(line, v1.CRLF) {
			status = .URI_Too_Long
			// No SP yet: the method itself is longer than any the server
			// implements, which RFC 9112 section 3 answers with 501.
			if !strings.contains(line, " ") {
				status = .Not_Implemented
			}
		}

		h1_answer(c, status, .Capacity, .Header_Oversized)
		return .Yield, true
	}

	deadline := h1_head_deadline(c, idle)
	n, error := stream_read(c._stream, c._input[c._used:], deadline)

	switch {
	case error == nil:
		c._used += n
		intrinsics.atomic_add_explicit(&c._stats.bytes_received, u64(n), .Relaxed)
		return .Yield, true
	case error_is(error, .Pending):
		// Nothing of a request yet: the start buffers go back while the
		// connection waits.
		if c._used == 0 && c._out_at == c._out_used {
			h1_head_close(c)
		}

		// The idle and head timeouts start when the connection first waits
		// for them, in the step that ended the request or read the head's
		// first octets: a head that arrives whole never reads the clock.
		if idle && c._idle == {} {
			c._idle = deadline_after(c._runtime, c._config.idle_timeout)
		} else if !idle && c._head == {} {
			c._head = deadline_after(c._runtime, c._config.head_timeout)
		}

		return h1_server_wait_step(c, true, false, h1_head_deadline(c, idle))
	case error_is(error, .Deadline_Exceeded):
		if idle {
			// An idle connection that times out has no request to answer.
			return h1_server_close(c), false
		}

		h1_answer(c, .Request_Timeout, .Deadline_Exceeded, .Deadline_Failed)
		return .Yield, true
	case error_is(error, .EOF):
		if !idle {
			// A head cut off by the peer's close is invalid peer data.
			h1_server_record(c, protocol_failed(), .Header_Incomplete)
		}

		return h1_server_close(c), false
	}

	return h1_server_fail(c, error), false
}

// The fixed request pool has not H1_HEAD_BLOCKS blocks: the connection
// reads nothing, so the peer waits in its own buffers (plan 148, 4.4), and
// queues in the pool's FIFO of waiters, which a block coming back wakes,
// longest waiter first. A waiter woken that still finds too few keeps its
// turn at the front. Idle meanwhile when no request started: it closes as
// an idle connection does at idle_timeout or a shutdown.
h1_head_starved :: proc(c: ^H1_Server) -> (Resume_Result, bool) {
	assert(c._blocks.fixed)

	if !c._starving {
		c._starving = true
		intrinsics.atomic_add_explicit(&c._stats.starved, 1, .Relaxed)
	}

	idle := c._used == 0

	if idle && (sync.atomic_load(&c._shutdown) || h1_server_aged(c)) {
		return h1_server_close(c), false
	}

	if idle && c._idle == {} {
		c._idle = deadline_after(c._runtime, c._config.idle_timeout)
	} else if !idle && c._head == {} {
		c._head = deadline_after(c._runtime, c._config.head_timeout)
	}

	limit := h1_head_deadline(c, idle)

	if deadline_expired(c._runtime, limit) {
		if !idle {
			h1_server_record(c, .Deadline_Exceeded, .Deadline_Failed)
		}

		return h1_server_close(c), false
	}

	c._waiter.wake, c._waiter.user = h1_head_wake, c
	if !budget.block_pool_wait(c._blocks, &c._waiter, h1_head_need_blocks(c)) {
		// The blocks came back meanwhile: take them now.
		return .Yield, true
	}

	result, _ := h1_server_wait_step(c, false, false, limit)

	if result == .Done {
		h1_head_wait_end(c)
	}

	return result, false
}

// A block came back to the pool: the connection tries again. false when its
// task cannot run, so the block goes to the next waiter.
h1_head_wake :: proc(user: rawptr) -> bool {
	c := cast(^H1_Server)user

	return wake(c._runtime, c._task)
}

// The start buffers, and with a fixed pool the arena's first block, for a
// request about to be read; a connection that waited for them stops
// waiting as soon as it has them, however it got them.
h1_head_acquire :: proc(c: ^H1_Server) -> budget.Error {
	if cause := h1_head_open(c); cause != nil {
		return cause
	}

	h1_head_wait_end(c)
	return nil
}

// Ends the connection's wait for blocks, if it waits: out of the pool's
// queue, so no later block's wake lands on a connection that no longer
// waits, and its ticket given up.
h1_head_wait_end :: proc(c: ^H1_Server) {
	if !c._starving {
		return
	}

	budget.block_pool_wait_end(c._blocks, &c._waiter)
	c._starving = false
}

// The blocks a fixed pool must have before the next head is read: the
// arena's first, unless the connection holds it, and the head block, unless
// it holds that or needs none (grown buffers of its own serve as both start
// buffers).
h1_head_need_blocks :: proc(c: ^H1_Server) -> int {
	need := 0

	if h1_head_block_wanted(c) {
		need += 1
	}

	if c._seed_block == nil {
		need += 1
	}

	return need
}

h1_head_block_wanted :: proc(c: ^H1_Server) -> bool {
	if c._head_block != nil {
		return false
	}

	return c._input == nil || c._out == nil
}

// The deadline of a read for the next head: idle_timeout (or the end of
// max_connection_duration, if sooner) while no octet of a request line came,
// head_timeout after. Zero while the timeout has not started.
h1_head_deadline :: proc(c: ^H1_Server, idle: bool) -> Deadline {
	if idle {
		// An idle connection also closes when max_connection_duration ends.
		return h2_earlier(c._idle, c._aged_at)
	}

	return c._head
}

// Whether raw holds no octet of a request line yet: nothing, or only empty
// lines (and the CR of one more), which a server ignores before a request
// line (RFC 9112 section 2.2).
h1_head_not_started :: proc(raw: string) -> bool {
	rest := raw[v1.request_leading_empty(raw):]

	return rest == "" || rest == "\r"
}

// Decodes the head that ends at length and starts the request, or an error
// answer for a head that cannot be served.
h1_request_begin :: proc(c: ^H1_Server, length: int) {
	raw := string(c._input[:length])
	intrinsics.atomic_add_explicit(&c._stats.requests, 1, .Relaxed)
	allocation: budget.Error

	if refusal := h1_request_arena(c); refusal != .None {
		allocation = refusal
	}

	if allocation != nil {
		if c._budget_failure == .None {
			c._budget_failure = allocation.(budget.Scope_Error) or_else .None
		}

		h1_answer(
			c,
			.Service_Unavailable,
			budget_allocator_failure(allocation),
			allocation.(mem.Allocator_Error) or_else .Out_Of_Memory,
		)
		return
	}

	// The request's own storage, which the connection frees when the
	// request ends: the header table and the path.
	h1_request_seed(c)
	internal := budget.arena_allocator(&c._arena)
	// Header entries follow the lines that arrived, not the maximum table.
	count := min(strings.count(raw, "\n"), c._config.max_headers)
	rejected := budget_rejections(internal)
	// Not zeroed: the decoder writes each entry it hands out.
	storage, error := mem.alloc_bytes_non_zeroed(
		count * size_of(http.Header),
		align_of(http.Header),
		internal,
	)
	headers := (cast([^]http.Header)raw_data(storage))[:count] if error == nil else nil

	if error != nil {
		failure, refusal := allocation_failure_budget(internal, error, rejected)
		h1_arena_end(c)
		budget.scope_tree_close_operation(&c._tree)
		if c._budget_failure == .None {
			c._budget_failure = refusal
		}

		h1_answer(c, .Service_Unavailable, failure, error)
		return
	}

	c._headers = headers
	head, status := v1.request_head_decode_framed(raw, headers, true)

	if status == .None && c._config.max_header_value_bytes > 0 {
		for field in head.headers {
			if len(field.value) > c._config.max_header_value_bytes {
				status = .Request_Header_Fields_Too_Large
				break
			}
		}
	}

	if status != .None {
		// Too many field lines is a bound reached (the head's size was bounded
		// before it was read); anything else the peer's head.
		if status == .Request_Header_Fields_Too_Large {
			h1_answer(c, status, .Capacity, http.HTTP_Error.Header_Limit)
		} else {
			h1_answer(c, status, protocol_failed(), http.HTTP_Error.Invalid_Header)
		}

		return
	}

	limit := c._config.max_request_body_bytes

	if head.content_length > 0 && i64(head.content_length) > limit {
		h1_answer(c, .Content_Too_Large, .Capacity, .Body_Oversized)
		return
	}

	path, _, path_error := h1_request_target(raw, internal)

	if path_error != nil {
		failure, refusal := allocation_failure_budget(internal, path_error, rejected)
		h1_arena_end(c)
		budget.scope_tree_close_operation(&c._tree)
		if c._budget_failure == .None {
			c._budget_failure = refusal
		}

		h1_answer(c, .Service_Unavailable, failure, path_error)
		return
	}

	c._request = {
		method           = head.method,
		path             = path,
		authority        = head.authority,
		scheme           = "https" if c._stream.kind != .TCP else "http",
		version          = head.version,
		headers          = head.headers,
		content_length   = i64(head.content_length),
		expects_continue = head.expect_continue,
		upgrade          = h1_request_upgrade(head.version, head.headers),
	}

	c._at = length
	// The request is set: from here the handler may allocate from the arena,
	// and h1_request_storage_allocator open its Binding.
	sync.lock(&c._request_mu)
	c._request_live = true
	sync.unlock(&c._request_mu)
	c._body_done = false

	switch {
	case head.chunked:
		c._framing = .Chunked
		c._request.content_length = -1
		before := budget_rejections(internal)
		chunk, refused := new(v1.Chunk_Decoder, internal)

		if refused != nil {
			failure, refusal := allocation_failure_budget(internal, refused, before)

			if c._budget_failure == .None {
				c._budget_failure = refusal
			}

			h1_answer(c, .Service_Unavailable, failure, refused)
			return
		}

		c._chunk = chunk
		if v1.chunk_decoder_init(
			c._chunk,
			u64(limit),
			c._config.max_head_bytes,
			c._config.max_headers,
		) != nil {
			h1_answer(c, .Internal_Server_Error, internal_fault(), .Invalid_Config)
			return
		}
	case head.content_length > 0:
		c._framing = .Length
		c._remaining = u64(head.content_length)
	case:
		c._framing = .None
		c._body_done = true
	}

	c._keep_alive =
		!h1_request_wants_close(&c._request) &&
		h1_server_more_requests(c._config.max_requests, c._requests + 1) &&
		!sync.atomic_load(&c._shutdown) &&
		!h1_server_aged(c)
	// The body limit has passed, so a peer waiting on 100-continue is told to
	// send at the first read. Body bytes that already arrived make it moot.
	c._awaiting = head.expect_continue && !c._body_done && c._used == length
	c._continue = c._awaiting && !c._config.no_continue
	c._continue_sent = 0
	h1_transfer_begin(&c._read, c._config.body_timeout)
	h1_transfer_begin(&c._continue_wait, c._config.write_timeout)
	c._continue_blocked = false
	c._phase = .Request
}

// One step of a request in progress: write what the response has, call the
// handler, write again, and finish the request once both are done.
h1_request_step :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	if c._deadline != {} && !c._response_done && deadline_expired(c._runtime, c._deadline) {
		return h1_response_expired(c)
	}

	if h1_peer_watched(c) {
		if gone, error := h1_peer_left(c); gone {
			if error_is(error, .EOF) {
				// The client ended its side after a complete request (a
				// half-close): it may still read. The watch is over, the
				// response is written once the handler answers, with
				// Connection: close, and the connection closes after it, as
				// Go's server does.
				c._watch_off = true
				c._close_after = true
			} else {
				// A reset or a failed read while the handler held its
				// request: the request ends now, as h1_server_cancel ends it.
				h1_server_record(c, error, .Deadline_Failed if is_timeout(error) else .IO_Failed)
				h1_server_abort(c)
				return .Done, false
			}
		}
	}

	progress, error := h1_response_pump(c)

	if error != nil && !error_is(error, .Pending) {
		return h1_server_fail(c, error), false
	}

	called := false
	step := Resume_Result.Waiting

	if !c._handler_done {
		// A read the handler waited on ends here: what it waited counts
		// against the peer, what it does next does not.
		h1_transfer_resume(c, &c._read)
		c._want_read = false
		step = c._handler(c, &c._request, c._user)
		called = true
		if c._phase != .Request {
			// The handler upgraded the connection; it is not called again.
			return .Yield, true
		}

		if step == .Done {
			c._handler_done = true
		}

		more_progress: bool
		more_progress, error = h1_response_pump(c)
		if error != nil && !error_is(error, .Pending) {
			return h1_server_fail(c, error), false
		}

		progress = progress || more_progress
	}

	if c._handler_done {
		if !c._responded {
			// The handler finished without a response: the body's failure if one
			// ended it, else a handler that never answered.
			status := c._body_status if c._body_status != .None else .Internal_Server_Error
			cause := c._body_error if c._body_error != nil else Error(.Wrong_Phase)
			h1_answer(c, status, cause, c._failure if c._failure != nil else .Invalid_Config)
			return .Yield, true
		}

		if c._response_done {
			if !c._body_done && !c._close_after {
				return h1_drain_step(c)
			}

			return h1_request_end(c)
		}

		if c._exchange == nil && !c._inline {
			// The handler gave its response up (h1_respond_abandon).
			h1_server_record(c, .Host_Cancelled, .Unexpected_EOF)
			return h1_server_close(c), false
		}

		if c._exchange != nil &&
		   c._out_at == c._out_used &&
		   c._view_at == len(c._view) &&
		   c._exchange.state == .Producing {
			// Nothing will finish the response: its framing cannot end. The
			// handler returned .Done before finishing its exchange.
			h1_server_record(c, .Wrong_Phase, .Unexpected_EOF)
			return h1_server_close(c), false
		}
	}

	if progress || (called && step == .Yield) || (called && step == .Done) {
		return .Yield, true
	}

	write := error_is(error, .Pending)
	deadline: Deadline
	if write {
		deadline = h1_transfer_wait(c, &c._write, h1_transfer_rate(c, c._write_rate))
	} else if c._continue_blocked {
		// A 100 Continue the Stream refused: held to write_timeout.
		write = true
		deadline = h1_transfer_wait(c, &c._continue_wait, 0)
	} else if c._want_read {
		deadline = h1_transfer_wait(c, &c._read, h1_transfer_rate(c, c._read_rate))
	}

	if c._deadline != {} && (deadline == {} || c._deadline.at < deadline.at) {
		deadline = c._deadline
	}

	return h1_server_wait_step(c, c._want_read || h1_peer_watched(c), write, deadline)
}

// Whether the connection watches the peer while the handler holds a request:
// its body was read, nothing past it is buffered, and the head buffer has
// room for what may come. A client that resets then ends the request at
// once, as Cowboy's terminate on tcp_closed does, so a long poll whose
// client left does not hold the connection until the handler's own event.
// A client that only ends its side (shutdown of its write half) may still
// read: the response is written and the connection closes after it, as Go's
// server does (its background read cancels the request's context, and the
// handler's response still goes out). Bytes of a pipelined request end the
// watch and stay buffered. A response written whole ends the watch: the
// client has its answer, and the handler that still holds the request (an
// answer the server owns waits for its end) returns at its next call.
h1_peer_watched :: proc(c: ^H1_Server) -> bool {
	return(
		c._phase == .Request &&
		!c._handler_done &&
		!c._response_done &&
		c._body_done &&
		!c._want_read &&
		!c._watch_off &&
		c._at == c._used &&
		c._staged_at == c._staged_used &&
		c._used < len(c._input)
	)
}

// One read for the watch: true when the peer ended its side (.EOF) or the
// Stream failed. Bytes that arrived are kept after the request for the next
// one.
h1_peer_left :: proc(c: ^H1_Server) -> (bool, Error) {
	n, error := stream_read(c._stream, c._input[c._used:], {})

	if n > 0 {
		c._used += n
		c._watch_off = true
		intrinsics.atomic_add_explicit(&c._stats.bytes_received, u64(n), .Relaxed)
	}

	switch {
	case error == nil || error_is(error, .Pending):
		return false, nil
	}

	return true, error
}

// h1_response_deadline passed with the response not done: 503 and close when
// the handler has not answered, else the Stream is aborted. The handler runs
// once more with request.closed and request.reset.
h1_response_expired :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	if c._responded {
		h1_server_record(c, .Deadline_Exceeded, .Deadline_Failed)
		h1_server_abort(c)
		return .Done, false
	}

	holding := !c._handler_done
	h1_answer(c, .Service_Unavailable, .Deadline_Exceeded, .Deadline_Failed)
	if holding {
		c._handler_done = true
		c._request.closed, c._request.reset = true, true
		_ = c._handler(c, &c._request, c._user)
	}

	return .Yield, true
}

// Writes an error answer or a 101, then finishes the connection.
h1_final_step :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	h1_transfer_resume(c, &c._write)
	for c._out_at < c._out_used {
		n, error := stream_write(c._stream, c._out[c._out_at:c._out_used], {})

		if n > 0 {
			c._out_at += n
			h1_written(c, n)
		}

		switch {
		case error == nil:
			continue
		case error_is(error, .Pending):
			if h1_transfer_expired(&c._write, h1_transfer_rate(c, c._write_rate)) {
				return h1_server_fail(c, .Deadline_Exceeded), false
			}

			deadline := h1_transfer_wait(c, &c._write, h1_transfer_rate(c, c._write_rate))

			return h1_server_wait_step(c, false, true, deadline)
		}

		return h1_server_fail(c, error), false
	}

	if c._phase == .Upgrade {
		// The bytes read past the request belong to the new protocol.
		if c._at < c._used {
			c._prefetched = c._input[c._at:c._used]
		} else if c._staged_at < c._staged_used {
			c._prefetched = c._staging[c._staged_at:c._staged_used]
		}

		c._upgraded = true
		c._requests += 1
	}

	return h1_server_close(c), false
}

// Writes what the response has: its head, then each body chunk the handler
// submitted (with chunk framing), then the terminal chunk, and completes the
// exchange. A chunk is taken from the exchange as soon as none is in flight,
// so the head or the previous chunk's framing still in c._out leaves in the
// same write as the chunk: a short response is one system call. .Pending: the
// Stream took no more.
h1_response_pump :: proc(c: ^H1_Server) -> (progress: bool, error: Error) {
	if !c._responded || c._response_done || (c._exchange == nil && !c._inline) {
		return
	}

	x := c._exchange
	// A wait the connection yielded for ends here. The writes come first;
	// only a write the Stream refuses is held to the stall window and the
	// rate (h1_write_refused).
	h1_transfer_resume(c, &c._write)

	for {
		if c._view == nil && x != nil {
			if c._out_at == c._out_used {
				h1_out_mark(c)
				c._out_at, c._out_used = 0, 0
			}

			if taken, skipped := h1_response_take(c, x); taken || skipped {
				progress = true
				if skipped {
					continue
				}
			}
		}

		out := c._out[c._out_at:c._out_used]
		view := c._view[c._view_at:]

		if len(out) == 0 && len(view) == 0 {
			if c._inline {
				c._response_done = true
				return true, {}
			}

			#partial switch x.state {
			case .Producing:
				return
			case .Finishing:
				// h1_response_take wrote the terminal chunk into an empty
				// c._out, which always has room for it.
				assert(!c._chunked || c._terminal)
				if failure := exchange_complete(x); failure != nil {
					// The handler's exchange was not in a state to complete.
					h1_server_record(c, .Wrong_Phase, nil)
					return progress, .Wrong_Phase
				}

				c._response_done = true
				return true, {}
			case .Complete:
				c._response_done = true
				return true, {}
			}

			// Cancelled or failed mid-response by the handler: its framing
			// cannot be finished.
			reason, _ := x.failure.(HTTP_Error)
			h1_server_record(c, .Host_Cancelled, reason if reason != .None else .Unexpected_EOF)
			return progress, .Host_Cancelled
		}

		n: int
		written: Error
		if len(view) == 0 {
			// One buffer: a plain send, without sendmsg's I/O vector.
			n, written = stream_write(c._stream, out, {})
		} else {
			parts := [2][]u8{ out, view }
			n, written = stream_write_parts(c._stream, parts[:], {})
		}

		if n > 0 {
			from_out := min(n, len(out))
			c._out_at += from_out
			c._view_at += n - from_out
			progress = true
			h1_written(c, n)
		}

		if c._view != nil && c._view_at == len(c._view) {
			// The chunk is out whole, and the framing ahead of it with it.
			assert(c._out_at == c._out_used)
			c._view, c._view_at = nil, 0
			_ = exchange_release_body(x)
			if c._chunked {
				h1_out_mark(c)
				c._out_at, c._out_used = 0, copy(c._out, v1.CRLF)
			}
		}

		if written != nil {
			return progress, h1_write_refused(c, written)
		}
	}
}

// Takes the exchange's next body chunk when nothing of the body is in flight:
// its chunk-size line goes into c._out behind what is still unwritten there,
// and the chunk becomes c._view. A chunk a HEAD, 204 or 304 may not carry, or
// an empty one, is released at once (skipped). A finishing chunked response
// with no chunk left gets its terminal chunk. Nothing is taken while c._out
// lacks room for the framing: what it holds goes out first.
h1_response_take :: proc(c: ^H1_Server, x: ^Exchange_Body) -> (taken, skipped: bool) {
	assert(c._view == nil)
	assert(c._view_at == 0)

	if x.state != .Producing && x.state != .Finishing {
		return
	}

	room := len(c._out) - c._out_used
	data, queued := exchange_body(x)

	if !queued {
		if x.state == .Finishing && c._chunked && !c._terminal && room >= len(H1_LAST_CHUNK) {
			c._terminal = true
			c._out_used += copy(c._out[c._out_used:], H1_LAST_CHUNK)
			return true, false
		}

		return
	}

	if !c._body_allowed || len(data) == 0 {
		// HEAD, 204 and 304 carry no body bytes.
		_ = exchange_release_body(x)
		return false, true
	}

	if c._chunked {
		if room < H1_CHUNK_LINE_BYTES {
			return
		}

		size := strconv.write_uint(c._out[c._out_used:], u64(len(data)), 16)
		c._out_used += len(size)
		c._out_used += copy(c._out[c._out_used:], v1.CRLF)
	}

	c._view = data
	return true, false
}

// Whether a request body the handler has not read to its end may be drained
// after the response to keep the connection (H1_Server_Config.max_drain_bytes):
// draining is on, the body has not failed, the client is not waiting for a
// 100 Continue it was never sent (it may never send the body), and a declared
// remainder fits the bound. A chunked body's end is checked as it is read.
h1_drain_allowed :: proc(c: ^H1_Server) -> bool {
	limit := c._config.max_drain_bytes

	if limit <= 0 || c._body_error != nil {
		return false
	}

	if c._awaiting && c._continue_sent == 0 {
		return false
	}

	return c._framing != .Length || c._remaining <= u64(limit)
}

// One step of draining the body the handler left unread, after its response
// was written: reads and discards it so the connection can serve the next
// request. The read is held to body_timeout and the minimum rate as the
// handler's reads are. A chunked body that has not ended within
// max_drain_bytes, a read that stalls or fails, or a shutdown closes the
// connection instead. The response was served, so a drain that fails is not
// the connection's failure (h1_server_failure).
h1_drain_step :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	if sync.atomic_load(&c._shutdown) || h1_server_aged(c) {
		// The connection closes after this request anyway.
		return h1_request_end(c)
	}

	scratch: [4 * mem.Kilobyte]u8
	error, failure := c._error, c._failure
	n, read := h1_request_read(c, scratch[:])

	switch {
	case read == nil:
		c._drained += i64(n)
		if c._drained > c._config.max_drain_bytes {
			c._close_after = true
			return h1_request_end(c)
		}

		if c._body_done {
			return h1_request_end(c)
		}

		return .Yield, true
	case error_is(read, .EOF):
		return h1_request_end(c)
	case error_is(read, .Pending):
		deadline := h1_transfer_wait(c, &c._read, h1_transfer_rate(c, c._read_rate))

		return h1_server_wait_step(c, true, false, deadline)
	}

	c._error, c._failure = error, failure
	c._close_after = true

	return h1_request_end(c)
}

// Ends the request: releases its storage and either closes the connection or
// carries the bytes already read past it to the front of the head buffer.
h1_request_end :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	c._requests += 1
	close :=
		c._close_after ||
		!c._keep_alive ||
		!c._body_done ||
		!h1_server_more_requests(c._config.max_requests, c._requests) ||
		sync.atomic_load(&c._shutdown) ||
		h1_server_aged(c)
	h1_request_release(c)
	// No request is held any more: a close now must not call the handler again
	// with request.closed (its request returned .Done).
	c._phase = .Head
	if close {
		return h1_server_close(c), false
	}

	h1_in_mark(c)

	if c._at < c._used {
		// A chunked body reads the head buffer to its end before the Stream.
		assert(c._staged_at == c._staged_used)
		c._used = copy(c._input, c._input[c._at:c._used])
	} else if c._staged_at < c._staged_used {
		// The bytes past a chunked body: the staging buffer, as large as the
		// head limit, becomes the head buffer.
		c._input, c._staging = c._staging, c._input
		c._used = copy(c._input, c._input[c._staged_at:c._staged_used])
	} else {
		c._used = 0
	}

	c._at, c._staged_at, c._staged_used = 0, 0, 0
	if c._staging != nil {
		h1_buffer_drop(c, &c._staging)
	}

	h1_buffers_shrink(c)
	// Taken when the connection first waits (h1_head_step).
	c._idle, c._head = {}, {}

	return .Yield, true
}

// Releases a request's storage and resets every per-request field.
h1_request_release :: proc(c: ^H1_Server) {
	if c._deferred_on {
		deferred_destroy(&c._deferred)
		c._deferred_on = false
	}

	// The headers, the path and whatever the handler took from the request's
	// allocator go with the arena.
	h1_arena_end(c)
	// No caller opens the Binding from here on: a late one is refused.
	sync.lock(&c._request_mu)
	c._request_live = false
	c._request_allocator = {}
	refusal := c._request_refusal
	c._request_refusal = .None
	sync.unlock(&c._request_mu)
	if c._budget_failure == .None {
		c._budget_failure = refusal
	}

	budget.scope_tree_close_operation(&c._tree)
	c._request = {}
	c._headers = nil
	c._framing = .None
	c._remaining = 0
	// The decoder went with the arena.
	c._chunk = nil

	c._body_done = false
	c._body_error = {}
	c._body_status = .None
	c._continue = false
	c._continue_sent = 0
	c._read = {}
	c._read_rate, c._write_rate = 0, 0
	c._continue_wait, c._continue_blocked = {}, false
	c._awaiting, c._drained = false, 0
	c._handler_done = false
	c._want_read = false
	c._keep_alive = false
	c._close_after = false
	c._responded = false
	c._response_done = false
	c._exchange = nil
	c._inline = false
	c._body_allowed = false
	c._chunked = false
	c._terminal = false
	c._view, c._view_at = nil, 0
	c._write = {}
	c._deadline, c._watch_off = {}, false
	h1_out_mark(c)
	c._out_at, c._out_used = 0, 0
}

// Queues an error answer with Connection: close; the connection closes after
// it. A request whose response already began cannot be answered: it closes.
h1_answer :: proc(c: ^H1_Server, status: http.HTTP_Status, error: Error, failure: http.Error) {
	h1_server_record(c, error, failure)
	if c._responded {
		c._phase = .Answer
		h1_out_mark(c)
		c._out_at, c._out_used = 0, 0
		return
	}

	interim := h1_continue_rest(c)
	date_buffer: [http.DATE_LENGTH]u8
	date := server_date(date_buffer[:])
	n, error := v1.response_head_encode_profile(
		c._out[len(interim):],
		{ status = int(status), content_length = 0 },
		.Close,
		date = date,
	)

	if error != nil {
		n = 0
	}

	n += h1_continue_settle(c, interim)
	h1_out_mark(c)
	c._out_at, c._out_used = 0, n
	c._responded = true
	c._phase = .Answer
	h1_transfer_begin(&c._write, c._config.write_timeout)
}

// The part of a 100 Continue the Stream has not taken, when it took some: a
// final response committed now must finish that line first.
h1_continue_rest :: proc(c: ^H1_Server) -> string {
	interim := v1.RESPONSE_CONTINUE

	if !c._continue || c._continue_sent <= 0 || c._continue_sent >= len(interim) {
		return ""
	}

	return interim[c._continue_sent:]
}

// Ends the 100 Continue as a final response is committed: puts rest (from
// h1_continue_rest) at the front of c._out, ahead of the head encoded after
// it, and drops the interim's wait, which the response's own write wait
// replaces. Returns len(rest).
h1_continue_settle :: proc(c: ^H1_Server, rest: string) -> int {
	n := copy(c._out, rest)
	c._continue = false
	c._continue_blocked = false

	return n
}

// Writes 100 Continue. .Pending until it is all out.
h1_continue_write :: proc(c: ^H1_Server) -> Error {
	interim := v1.RESPONSE_CONTINUE

	h1_transfer_resume(c, &c._continue_wait)
	c._continue_blocked = false
	for c._continue_sent < len(interim) {
		n, error := stream_write(c._stream, transmute([]u8)interim[c._continue_sent:], {})

		if n > 0 {
			c._continue_sent += n
			intrinsics.atomic_add_explicit(&c._stats.bytes_sent, u64(n), .Relaxed)
			h1_transfer_progress(&c._continue_wait, n, 0)
		}

		switch {
		case error == nil:
			continue
		case error_is(error, .Pending):
			// The client does not read its 100 Continue: write_timeout bounds
			// the wait (h1_request_step arms it).
			if h1_transfer_expired(&c._continue_wait, 0) {
				return h1_body_fail(c, .Deadline_Exceeded, .Request_Timeout, .Deadline_Failed)
			}

			c._continue_blocked = true
			return error
		case error_is(error, .Deadline_Exceeded):
			return h1_body_fail(c, error, .Request_Timeout, .Deadline_Failed)
		}

		return h1_body_fail(c, error, .None, .IO_Failed)
	}

	c._continue = false

	return {}
}

// Reads request body bytes from the Stream into buffer.
h1_body_read :: proc(c: ^H1_Server, buffer: []u8) -> (int, Error) {
	n, error := stream_read(c._stream, buffer, {})

	if n > 0 {
		c._awaiting = false
		intrinsics.atomic_add_explicit(&c._stats.bytes_received, u64(n), .Relaxed)
		h1_transfer_progress(&c._read, n, h1_transfer_rate(c, c._read_rate))
	}

	switch {
	case error == nil:
		return n, {}
	case error_is(error, .Pending):
		return 0, h1_read_pending(c)
	case error_is(error, .Deadline_Exceeded):
		return 0, h1_body_fail(c, error, .Request_Timeout, .Deadline_Failed)
	case error_is(error, .EOF):
		// The peer ended the stream inside the body: a truncated message.
		return 0, h1_body_fail(c, protocol_failed(), .Bad_Request, .Unexpected_EOF)
	}

	return 0, h1_body_fail(c, error, .None, .IO_Failed)
}

// Records a request body failure: sticky for the request, and the status of
// the answer if the handler gives none. The connection closes after it.
h1_body_fail :: proc(
	c: ^H1_Server,
	error: Error,
	status: http.HTTP_Status,
	failure: http.Error,
) -> Error {
	c._body_error = error
	c._body_status = status
	c._close_after = true
	h1_server_record(c, error, failure)

	return error
}

// Whether the shutdown deadline passed while a request is still open. A
// request whose response was served and whose handler returned is only
// draining its unread body: the drain ends at once under a shutdown
// (h1_drain_step) and the connection closes, so the deadline passing is no
// failure of a request that is done, and an abort here could reset the
// socket under a response the client has not read to its end (RFC 9112
// section 9.6).
h1_server_stop_passed :: proc(c: ^H1_Server) -> bool {
	if c._phase != .Request || (c._handler_done && c._response_done) {
		return false
	}

	stop := h1_server_stop(c)

	return stop != {} && deadline_expired(c._runtime, stop)
}

// Arms the Stream's wait, ending it by the shutdown deadline while a request
// is open. A failure finishes the connection. When the Stream made progress
// (a read or write completed, data staged, readiness recorded) the step loop
// goes on in this resume (more), rather than yielding the task: a connection
// yields only for work it still has and otherwise waits on its socket's
// readiness. A nil without progress (a passed deadline, a cancelled task's
// sleep) yields once, so the next resume's checks run, as before.
// H1_STEP_LIMIT bounds the resume.
h1_server_wait_step :: proc(
	c: ^H1_Server,
	read, write: bool,
	deadline: Deadline,
) -> (Resume_Result, bool) {
	deadline := deadline

	if c._phase == .Request {
		if stop := h1_server_stop(c); stop != {} && (deadline == {} || stop.at < deadline.at) {
			deadline = stop
		}
	}

	error, progressed := stream_wait_progress(c._stream, read, write, deadline)

	switch {
	case error == nil:
		return .Yield, progressed
	case error_is(error, .Pending):
		return .Waiting, false
	}

	return h1_server_fail(c, error), false
}

h1_server_fail :: proc(c: ^H1_Server, error: Error) -> Resume_Result {
	h1_server_record(c, error, .Deadline_Failed if is_timeout(error) else .IO_Failed)

	return h1_server_close(c)
}

// Finishes the connection. A handler that still holds a request runs once
// more with request.closed and request.reset; the phase is already Closed then,
// so nothing it does reaches the peer.
h1_server_close :: proc(c: ^H1_Server) -> Resume_Result {
	h1_head_wait_end(c)
	holding := c._phase == .Request && !c._handler_done
	c._phase = .Closed
	if holding {
		c._handler_done = true
		c._request.closed, c._request.reset = true, true
		_ = c._handler(c, &c._request, c._user)
	}

	return .Done
}

// Ends the connection now: the handler's last call, then the Stream aborted,
// once.
h1_server_abort :: proc(c: ^H1_Server) {
	_ = h1_server_close(c)
	if !c._aborted && !c._taken {
		c._aborted = true
		stream_abort(c._stream)
	}
}

// The shutdown deadline; zero without one, or before h1_server_shutdown.
h1_server_stop :: proc(c: ^H1_Server) -> Deadline {
	if !sync.atomic_load(&c._shutdown) {
		return {}
	}

	return { at = sync.atomic_load(&c._stop_at), epoch = sync.atomic_load(&c._stop_epoch) }
}

// Keeps the first failure: its Error and its HTTP detail.
h1_server_record :: proc(c: ^H1_Server, error: Error, failure: http.Error) {
	if c._error == nil {
		c._error = error
	}

	if c._failure == nil {
		c._failure = failure
	}
}

h1_written :: proc(c: ^H1_Server, n: int) {
	intrinsics.atomic_add_explicit(&c._stats.bytes_sent, u64(n), .Relaxed)
	h1_transfer_progress(&c._write, n, h1_transfer_rate(c, c._write_rate))
}

// Whether this request may be followed by another on the connection.
h1_server_reusable :: proc(c: ^H1_Server) -> bool {
	return c._keep_alive && !c._close_after && !sync.atomic_load(&c._shutdown) && !h1_server_aged(c)
}

// Whether max_connection_duration has ended the connection's life.
h1_server_aged :: proc(c: ^H1_Server) -> bool {
	return c._aged_at != {} && deadline_expired(c._runtime, c._aged_at)
}

h1_server_free :: proc(c: ^H1_Server) {
	// Whatever ended the connection (a closing response, a head cut short,
	// an abort, an upgrade), its block goes back with both regions zeroed
	// whole: once per connection, and no path's marks to trust.
	if c._head_block != nil {
		c._head_in_seen, c._head_out_seen = H1_HEAD_START_BYTES, H1_OUT_START_BYTES
	}

	if c._allocator.procedure != nil {
		h1_buffer_drop(c, &c._input)
		h1_buffer_drop(c, &c._staging)
		h1_buffer_drop(c, &c._out)
		delete(c._kept, c._allocator)
	}

	c._kept = nil

	h1_head_wait_end(c)

	h1_head_block_give(c)
	h1_seed_give(c)
	budget.release(&c._head_lease)
	c._head_charged = 0
	c._input, c._staging, c._out, c._prefetched = nil, nil, nil, nil
	budget.arena_destroy(&c._arena)
	c._arena_per_request = false
	if c._blocks == &c._own_blocks {
		budget.block_pool_destroy(&c._own_blocks)
	}

	c._blocks = nil
	assert(c._buffer_charged == 0)
	budget.release(&c._buffer_lease)
	if c._buffers == &c._own_buffers {
		budget.block_pool_destroy(&c._own_buffers)
	}

	c._buffers = nil
	budget.scope_tree_close(&c._tree)
}

// After h1_server_detach, once the bytes read past the upgrade were copied
// (ws_session_bind): the start buffers and their block go back, zeroed, so
// an upgraded connection does not hold them for the new protocol's life.
// prefetched is no longer valid. The request's strings are copied out first,
// into one block of twice the head's size at most, so they stay valid until
// h1_server_destroy. A copy the allocator refused keeps the buffers and
// returns its error: the request stays valid either way.
h1_server_release_buffers :: proc(c: ^H1_Server) -> Error {
	if !h1_server_valid(c) || !c._taken {
		return nil
	}

	if c._input != nil {
		if kept := h1_request_keep(c); kept != nil {
			return kept
		}
	}

	if c._head_block != nil {
		c._head_in_seen, c._head_out_seen = H1_HEAD_START_BYTES, H1_OUT_START_BYTES
	}

	h1_buffer_drop(c, &c._input)
	h1_buffer_drop(c, &c._staging)
	h1_buffer_drop(c, &c._out)
	h1_head_block_give(c)
	c._at, c._used, c._out_at, c._out_used, c._prefetched = 0, 0, 0, 0, nil
	c._staged_at, c._staged_used = 0, 0

	return nil
}

// Copies the request's strings (method, authority, path, version, upgrade,
// each header's name and value) into c._kept and points the request at the
// copies. The method, the version and the header names and values are
// disjoint parts of the head, as is an origin-form path. The rest repeat
// other disjoint parts: authority the Host value or the target's authority,
// upgrade the Upgrade value, an absolute-form path the target's path. So the
// head's octets bound each group, and the copy is at most twice the head.
h1_request_keep :: proc(c: ^H1_Server) -> Error {
	request := &c._request
	size :=
		len(request.method) +
		len(request.authority) +
		len(request.path) +
		len(request.version) +
		len(request.upgrade)

	for header in request.headers {
		size += len(header.name) + len(header.value)
	}

	if size == 0 {
		return nil
	}

	rejected := budget_rejections(c._allocator)
	kept, error := make([]u8, size, c._allocator)

	if error != nil {
		return allocation_failure(c._allocator, error, rejected)
	}

	at := 0
	request.method = h1_keep_string(kept, &at, request.method)
	request.authority = h1_keep_string(kept, &at, request.authority)
	request.path = h1_keep_string(kept, &at, request.path)
	request.version = h1_keep_string(kept, &at, request.version)
	request.upgrade = h1_keep_string(kept, &at, request.upgrade)

	for &header in request.headers {
		header.name = h1_keep_string(kept, &at, header.name)
		header.value = h1_keep_string(kept, &at, header.value)
	}

	assert(at == size)
	c._kept = kept

	return nil
}

h1_keep_string :: proc(kept: []u8, at: ^int, text: string) -> string {
	n := copy(kept[at^:], text)
	result := string(kept[at^:][:n])
	at^ += n

	return result
}

// Chooses the requests' pool and the grown buffers' and, for zero
// request_limits, opens the arena they share on the connection's scope.
h1_arena_begin :: proc(c: ^H1_Server) -> budget.Error {
	c._buffers = c._config.buffers
	if c._buffers == nil {
		// No spare: a grown buffer goes back to the allocator with its
		// request, as it always did.
		config := budget.Block_Pool_Config {
			block_bytes = h1_buffer_bytes(c._config.max_head_bytes),
			keep        = 0,
			backing     = c._allocator,
		}

		if error := budget.block_pool_init(&c._own_buffers, config); error != .None {
			return error
		}

		c._buffers = &c._own_buffers
	}

	c._blocks = c._config.blocks
	if c._blocks == nil {
		// One spare: the start buffers' block, given back each time the
		// connection waits for a request, is taken again without the
		// allocator.
		config := budget.Block_Pool_Config {
			block_bytes = REQUEST_BLOCK_BYTES,
			keep        = 1,
			backing     = c._backing,
		}

		if error := budget.block_pool_init(&c._own_blocks, config); error != .None {
			return error
		}

		c._blocks = &c._own_blocks
	}

	if c._config.request_limits != {} && budget.managed(c._tree.connection) {
		return nil
	}

	if error := budget.arena_init(
		&c._arena,
		c._blocks,
		c._tree.connection,
		c._config.request_bytes,
	); error != .None {
		return error
	}

	return nil
}

// Opens the arena of the request that begins: with request_limits, the
// request's operation scope and an arena on it; without, the connection's
// arena serves every request.
h1_request_arena :: proc(c: ^H1_Server) -> budget.Scope_Error {
	if c._arena.pool != nil {
		return .None
	}

	limits := c._config.request_limits

	if error := budget.scope_tree_open_operation_scope(&c._tree, limits); error != .None {
		return error
	}

	if error := budget.arena_init(
		&c._arena,
		c._blocks,
		c._tree.operation,
		c._config.request_bytes,
	); error != .None {
		budget.scope_tree_close_operation(&c._tree)
		return error
	}

	c._arena_per_request = true
	return .None
}

// The request's allocator, for the handler's per-request memory: the
// request's arena (plan 148, 4.5), whose blocks come from the request pools
// and whose scope, with request_limits, is the request's own.
// - Allocate through it only on the connection's task, while the request is
//   in progress (before the handler's final .Done); another thread is a
//   programming error, stopped with ensure.
// - What it gave stays valid until the request ends, and goes with the
//   arena then: a free gives back only the latest allocation's bytes, and
//   nothing is to be freed after.
// - It holds at most request_bytes with the head's own storage: past them,
//   or with the pool empty, an allocation is .Out_Of_Memory, for the
//   handler to answer 503 or 413, or stream instead of buffering.
// - After the request ended, the allocator refuses every allocation and a
//   free of anything is ignored: an allocator kept from one request is not
//   the next request's.
h1_request_allocator :: proc(c: ^H1_Server) -> mem.Allocator {
	return { h1_handler_allocator_proc, c }
}

h1_handler_allocator_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	c := cast(^H1_Server)data

	assert(c != nil)
	if mode == .Query_Features || mode == .Query_Info {
		return budget.arena_allocator_proc(nil, mode, size, alignment, old_memory, old_size)
	}

	// The arena is the connection task's: another thread would race it.
	ensure(is_current_task(c._task), "async: request_allocator used off the request's task")
	if c._self != c || !c._request_live {
		if mode == .Free || mode == .Free_All do return nil, nil
		return nil, .Out_Of_Memory
	}

	assert(c._arena.pool != nil)
	if mode == .Free_All {
		// The head's table and path share the arena: only the request's end
		// clears it.
		return nil, .Mode_Not_Implemented
	}

	return budget.arena_allocator_proc(&c._arena, mode, size, alignment, old_memory, old_size)
}

// The library's own per-request storage beside the handler's arena: what
// response_bytes copies and an exchange's slots, which an exchange may hold
// past the arena's clear. The request's Binding on its operation scope (the
// connection's scope for zero request_limits), or the connection's backing
// allocator when unmanaged.
// - Allocate through it only while the request is in progress, before the
//   handler's final .Done; from any thread. The first call opens the Binding
//   once, so a request that never asks costs none, and every caller gets the
//   same allocator.
// - Memory it gave stays valid until freed, and may be freed through it from
//   any thread at any time, after the request too: each allocation holds its
//   Binding.
// - A call after the request ended, or after h1_server_destroy, returns an
//   allocator that refuses every allocation and leaves the connection's
//   scopes alone.
// When the budget refuses to open the Binding, the allocator refuses every
// allocation and the refusal is the connection's budget failure
// (h1_server_failure).
h1_request_storage_allocator :: proc(c: ^H1_Server) -> mem.Allocator {
	if c == nil || !any_thread_enter(&c._gate) {
		return h1_refusing_allocator()
	}

	defer any_thread_leave(&c._gate)
	if c._self != c {
		return h1_refusing_allocator()
	}

	sync.lock(&c._request_mu)
	defer sync.unlock(&c._request_mu)
	if !c._request_live {
		return h1_refusing_allocator()
	}

	if c._request_allocator.procedure != nil {
		return c._request_allocator
	}

	allocator: mem.Allocator
	error: budget.Error
	if !budget.managed(c._tree.connection) {
		allocator = c._backing
	} else if budget.managed(c._tree.operation) {
		allocator, error = budget.scope_tree_bind_operation(&c._tree, c._backing)
	} else {
		allocator, error = budget.scope_tree_adopt_operation(
			&c._tree,
			c._tree.connection,
			c._backing,
		)
	}

	if error != nil {
		c._request_refusal = error.(budget.Scope_Error) or_else .None
		allocator = h1_refusing_allocator()
	}

	c._request_allocator = allocator
	return allocator
}

// An allocator that refuses every allocation with .Out_Of_Memory. It gave
// nothing, so a free of anything but nil is .Invalid_Pointer: free through
// the allocator that made the memory.
h1_refusing_allocator :: proc() -> mem.Allocator {
	return { h1_refusing_allocator_proc, nil }
}

h1_refusing_allocator_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	#partial switch mode {
	case .Free:
		return nil, nil if old_memory == nil else .Invalid_Pointer
	case .Free_All:
		return nil, nil
	case .Query_Features:
		return nil, .Mode_Not_Implemented
	}

	return nil, .Out_Of_Memory
}

// Frees the request's storage: clears the shared arena, or destroys the
// request's own.
h1_arena_end :: proc(c: ^H1_Server) {
	if c._arena_per_request {
		if h1_seed_kept(c) {
			c._seed_block = budget.arena_unseed(&c._arena)
		}

		budget.arena_destroy(&c._arena)
		c._arena_per_request = false
		return
	}

	// An idle connection holds no request block: it goes back to the
	// worker's pool, from which the next request takes it again. A fixed
	// pool's connection that keeps its head block (a request pipelined or
	// read already) keeps the arena's first block beside it for the next
	// request, so that one, too, never finds the pool empty after its head.
	if h1_seed_kept(c) {
		c._seed_block = budget.arena_unseed(&c._arena)
		return
	}

	budget.arena_clear(&c._arena)
}

h1_seed_kept :: proc(c: ^H1_Server) -> bool {
	if c._blocks == nil || !c._blocks.fixed {
		return false
	}

	return c._head_block != nil && c._seed_block == nil
}

// Replaces buffer with size octets of a slot of the grown buffers' pool
// that begin with its first keep octets. A failure leaves buffer as it was
// and gives the allocator's error, the connection's Error for it (.Capacity
// for a fixed pool with no slot, plan 148, 4.4), and the budget's refusal
// behind a .Capacity.
h1_buffer_resize :: proc(
	c: ^H1_Server,
	buffer: ^[]u8,
	size, keep: int,
) -> (
	cause: mem.Allocator_Error,
	failure: Error,
	refusal: budget.Scope_Error,
) {
	assert(size > 0)
	assert(size <= c._buffers.block_bytes)
	assert(keep >= 0)
	assert(keep <= size)
	assert(keep <= len(buffer^))

	charged := c._buffers.fixed && c._head_managed

	if charged {
		if refused := h1_buffer_charge(c, c._buffer_charged + size); refused != .None {
			return .Out_Of_Memory, .Capacity, refused
		}
	}

	rejected := budget_rejections(c._allocator)
	slot, taken := budget.block_take(c._buffers)

	if taken != nil {
		if charged {
			h1_buffer_charge(c, c._buffer_charged - size)
		}

		if lacking, allocator := taken.(mem.Allocator_Error); allocator {
			failure, refusal = allocation_failure_budget(c._allocator, lacking, rejected)
			return lacking, failure, refusal
		}

		return .Out_Of_Memory, budget_allocator_failure(taken), .None
	}

	next := slot[:size]
	copy(next, buffer[:keep])
	if buffer == &c._input {
		h1_in_mark(c)
	}

	h1_buffer_drop(c, buffer)
	buffer^ = next
	// A start buffer that left the block is charged by its slot now.
	_ = h1_head_charge(c, h1_head_need(c))

	return
}

// Gives buffer's slot back unless it is a region of the head block, and
// empties it.
h1_buffer_drop :: proc(c: ^H1_Server, buffer: ^[]u8) {
	if buffer^ != nil && !h1_in_head_block(c, buffer^) {
		if c._buffers.fixed && c._head_managed {
			h1_buffer_charge(c, c._buffer_charged - len(buffer^))
		}

		budget.block_give(c._buffers, raw_data(buffer^))
	}

	buffer^ = nil
}

// Charges the buffer lease bytes when the scope is managed: .None, or the
// scope's refusal of more, which leaves the lease as it was. What it charges
// of the pool's slots the pool's gauge leaves out, so memory_limit sees each
// octet once. Fewer bytes than charged always succeed.
h1_buffer_charge :: proc(c: ^H1_Server, bytes: int) -> budget.Scope_Error {
	assert(bytes >= 0)
	assert(c._head_managed)
	if bytes == c._buffer_charged {
		return .None
	}

	if bytes == 0 {
		budget.release(&c._buffer_lease)
	} else if c._buffer_lease == {} {
		lease, refused := budget.reserve(c._tree.connection, { bytes = u64(bytes) })

		if refused != .None {
			return refused
		}

		c._buffer_lease = lease
	} else {
		cost := budget.Cost {
			bytes = u64(bytes),
		}

		if refused := budget.replace(&c._buffer_lease, cost); refused != .None {
			return refused
		}
	}

	budget.gauge_add(c._buffers.gauge, i64(c._buffer_charged - bytes))
	c._buffer_charged = bytes
	return .None
}

h1_in_head_block :: proc(c: ^H1_Server, buffer: []u8) -> bool {
	base, at := uintptr(c._head_block), uintptr(raw_data(buffer))

	return c._head_block != nil && at >= base && at < base + REQUEST_BLOCK_BYTES
}

// Gives the start buffers to a request about to be read: the head block's
// regions for those the connection does not hold. A pool with no spare
// takes a block from its backing, counted on the gauge; the scope was
// charged for them at begin (_head_lease). A fixed pool with none is
// .Exhausted (h1_head_starved), the scope's refusal its Scope_Error.
h1_head_open :: proc(c: ^H1_Server) -> budget.Error {
	if c._blocks.fixed {
		h1_head_blocks(c) or_return
	}

	if c._input != nil && c._out != nil {
		return nil
	}

	if c._head_block == nil {
		if refused := h1_head_charge(c, h1_head_need(c)); refused != .None {
			return refused
		}

		c._head_block = budget.block_take(c._blocks) or_return
		h1_head_gauge(c)
	}

	if c._input == nil {
		c._input = c._head_block[:min(H1_HEAD_START_BYTES, c._config.max_head_bytes)]
	}

	if c._out == nil {
		c._out = c._head_block[H1_HEAD_START_BYTES:][:H1_OUT_START_BYTES]
	}

	return nil
}

// A fixed pool: the head block and the arena's first block, whichever the
// connection lacks, both at once or neither, so a head is never read only
// to find no block for its arena (plan 148, 4.4: an empty pool is
// backpressure before the head, never a 503 after). A connection that took
// one and waited for the other would hold it from one that could run. The
// head block is charged as h1_head_open charges it.
h1_head_blocks :: proc(c: ^H1_Server) -> budget.Error {
	need := h1_head_need_blocks(c)

	if need == 0 {
		return nil
	}

	if !budget.block_pool_ready(c._blocks, need) {
		return budget.Allocator_Error.Exhausted
	}

	if h1_head_block_wanted(c) {
		if refused := h1_head_charge(c, h1_head_need(c)); refused != .None {
			return refused
		}

		head, taken := budget.block_take(c._blocks)

		// block_pool_ready found them.
		assert(taken == nil)
		c._head_block = head
		h1_head_gauge(c)
	}

	if c._seed_block == nil {
		seed, taken := budget.block_take(c._blocks)

		assert(taken == nil)
		c._seed_block = seed
	}

	return nil
}

// When the connection is about to wait with nothing unread and nothing to
// write: the start buffers go back, and their block to the pool, with what
// was written of it zeroed (a request's octets, a response's). A buffer that
// grew past its start size is freed.
h1_head_close :: proc(c: ^H1_Server) {
	assert(c._at == c._used && c._out_at == c._out_used && c._staging == nil)
	h1_in_mark(c)
	h1_out_mark(c)
	h1_buffer_drop(c, &c._input)
	h1_buffer_drop(c, &c._out)
	c._at, c._used, c._out_at, c._out_used = 0, 0, 0, 0
	h1_head_block_give(c)
	// The grown buffers just freed leave room for the start buffers' charge
	// again; a refusal is retried when the block is next taken.
	_ = h1_head_charge(c, h1_head_need(c))
}

// What the lease must charge: each start buffer that is the block's, or
// that the block will give (none held).
h1_head_need :: proc(c: ^H1_Server) -> int {
	need := 0

	if c._input == nil || h1_in_head_block(c, c._input) {
		need += min(H1_HEAD_START_BYTES, c._config.max_head_bytes)
	}

	if c._out == nil || h1_in_head_block(c, c._out) {
		need += H1_OUT_START_BYTES
	}

	return need
}

// Charges the lease bytes when the scope is managed: .None, or the scope's
// refusal of more, which leaves the lease as it was.
h1_head_charge :: proc(c: ^H1_Server, bytes: int) -> budget.Scope_Error {
	if !c._head_managed || bytes == c._head_charged {
		return .None
	}

	if bytes == 0 {
		budget.release(&c._head_lease)
	} else if c._head_lease == {} {
		lease, refused := budget.reserve(c._tree.connection, { bytes = u64(bytes) })

		if refused != .None {
			return refused
		}

		c._head_lease = lease
	} else if refused := budget.replace(&c._head_lease, { bytes = u64(bytes) }); refused != .None {
		return refused
	}

	c._head_charged = bytes
	h1_head_gauge(c)
	return .None
}

// Leaves out of the pool's gauge what of the held block the lease charges.
h1_head_gauge :: proc(c: ^H1_Server) {
	want := 0

	if c._head_block != nil {
		want = c._head_charged
	}

	if c._blocks != nil {
		budget.gauge_add(c._blocks.gauge, i64(c._head_uncounted - want))
	}

	c._head_uncounted = want
}

// Records how far the input region of the block holds octets, before
// c._used goes back.
h1_in_mark :: proc(c: ^H1_Server) {
	if h1_in_head_block(c, c._input) {
		c._head_in_seen = max(c._head_in_seen, c._used)
	}
}

// Records how far the output region of the block holds octets, before
// c._out_used goes back.
h1_out_mark :: proc(c: ^H1_Server) {
	if h1_in_head_block(c, c._out) {
		c._head_out_seen = max(c._head_out_seen, c._out_used)
	}
}

// Gives the block back with what was written of it zeroed.
h1_head_block_give :: proc(c: ^H1_Server) {
	if c._head_block == nil {
		return
	}

	mem.zero_explicit(c._head_block, c._head_in_seen)
	mem.zero_explicit(c._head_block[H1_HEAD_START_BYTES:], c._head_out_seen)
	c._head_in_seen, c._head_out_seen = 0, 0
	budget.block_give(c._blocks, c._head_block)
	c._head_block = nil
	h1_head_gauge(c)
	h1_seed_give(c)
}

// Gives back the arena's first block when no request took it.
h1_seed_give :: proc(c: ^H1_Server) {
	if c._seed_block == nil {
		return
	}

	budget.block_give(c._blocks, c._seed_block)
	c._seed_block = nil
}

// Seeds the request's arena, which holds no block yet, with the block taken
// with the head's. A refusal of its charge (request_bytes, the scope) gives
// it back: the allocation that follows meets the same refusal.
h1_request_seed :: proc(c: ^H1_Server) {
	if c._seed_block == nil || c._arena.first != nil {
		return
	}

	if budget.arena_seed(&c._arena, c._seed_block) == .None {
		c._seed_block = nil
		return
	}

	h1_seed_give(c)
}

// Allocates the staging buffer for a chunked body's reads from the Stream. A
// refusal fails the body: answered 503 unless the handler answers first.
h1_staging_open :: proc(c: ^H1_Server) -> Error {
	assert(c._staging == nil)
	assert(c._framing == .Chunked)

	cause, failure, refusal := h1_buffer_resize(c, &c._staging, c._config.max_head_bytes, 0)

	if cause == nil {
		return nil
	}

	if c._budget_failure == .None {
		c._budget_failure = refusal
	}

	return h1_body_fail(c, failure, .Service_Unavailable, cause)
}

// Between requests: returns a head buffer that grew to its start region
// of the block when what it holds of the next request fits, keeping those
// octets, and the response head buffer to its own. The block stays for the
// next request: the connection gives it back only when it is about to wait
// for one (h1_head_step), so a request already buffered, or one that
// arrives before the next read, takes no block. A shrink that finds no
// block keeps the larger buffer, which serves as well.
h1_buffers_shrink :: proc(c: ^H1_Server) {
	assert(c._at == 0)
	assert(c._staging == nil)

	start := min(H1_HEAD_START_BYTES, c._config.max_head_bytes)

	if len(c._input) > start && c._used <= start && !h1_in_head_block(c, c._input) {
		h1_shrink_block(c)

		if c._head_block != nil && h1_head_charge(c, h1_head_need(c) + start) == .None {
			region := c._head_block[:start]
			copy(region, c._input[:c._used])
			h1_buffer_drop(c, &c._input)
			c._input = region
		}
	}

	if len(c._out) > H1_OUT_START_BYTES && c._out_at == c._out_used {
		h1_shrink_block(c)

		if c._head_block != nil &&
		   h1_head_charge(c, h1_head_need(c) + H1_OUT_START_BYTES) == .None {
			h1_buffer_drop(c, &c._out)
			c._out = c._head_block[H1_HEAD_START_BYTES:][:H1_OUT_START_BYTES]
		}
	}
}

// Takes the head block for h1_buffers_shrink when the connection holds none:
// from a fixed pool only with the arena's first block beside it, as
// h1_head_blocks does, and never waiting: a shrink that finds none keeps
// the larger buffer.
h1_shrink_block :: proc(c: ^H1_Server) {
	if c._head_block != nil {
		return
	}

	// The head block, and the arena's first unless held: an opportunistic
	// look, which an empty pool does not count as exhausted.
	need := 1 if c._seed_block != nil else 2

	if c._blocks.fixed && !budget.block_pool_has(c._blocks, need) {
		return
	}

	c._head_block, _ = budget.block_take(c._blocks)
	h1_head_gauge(c)
	if c._blocks.fixed && c._seed_block == nil {
		seed, taken := budget.block_take(c._blocks)

		assert(taken == nil)
		c._seed_block = seed
	}
}

// Makes room in c._out for a response head with fields: a head that may not
// fit the buffer kept between requests grows it to H1_OUT_BYTES for its
// request. The bound counts each field whole and H1_OUT_FIXED_BYTES for the
// rest, so it never falls short of what the encoders write.
h1_out_room :: proc(c: ^H1_Server, fields: []http.Header) -> Error {
	assert(c._out_at == c._out_used)

	if len(c._out) >= H1_OUT_BYTES {
		return nil
	}

	if h1_out_bound(fields) <= len(c._out) {
		return nil
	}

	_, failure, _ := h1_buffer_resize(c, &c._out, H1_OUT_BYTES, 0)

	return failure
}

// The most a response head with fields takes in c._out, with the rest of a
// 100 Continue ahead of it.
h1_out_bound :: proc(fields: []http.Header) -> int {
	bound := H1_OUT_FIXED_BYTES

	for field in fields {
		bound += len(field.name) + len(field.value) + len(": \r\n")
	}

	return bound
}

// Starts a transfer: nothing measured until the connection waits on the peer.
h1_transfer_begin :: proc(t: ^H1_Transfer, stall: time.Duration) {
	t^ = { stall = stall }
	http.rate_begin(&t.account, 0, stall)
}

// The rate a transfer must keep: its request's own (override), else the
// connection's; zero or less is none.
h1_transfer_rate :: proc(c: ^H1_Server, override: int) -> i64 {
	rate := override if override != 0 else c._config.min_transfer_rate

	return i64(max(rate, 0))
}

// count octets moved at rate (zero: no rate): the stall window starts over and
// the rule's balance comes down.
h1_transfer_progress :: proc(t: ^H1_Transfer, count: int, rate: i64) {
	t.account.rate = rate
	if count > 0 {
		t.moved = t.account.charged
		http.rate_pay(&t.account, i64(count))
	}
}

// Ends a wait the connection yielded for: the time it lasted is the peer's,
// at most one tick of it.
h1_transfer_resume :: proc(c: ^H1_Server, t: ^H1_Transfer) {
	if !t.account.waiting {
		return
	}

	http.rate_tick(&t.account, deadline_after(c._runtime, 0).at, false)
}

// The time waited on the peer the transfer may still spend at rate (zero: no
// rate): what is left of the stall window, and of the rule's grace.
h1_transfer_left :: proc(t: ^H1_Transfer, rate: i64) -> time.Duration {
	left := t.stall - (t.account.charged - t.moved)

	if rate > 0 {
		left = min(left, t.stall - t.account.debt)
	}

	return left
}

// The transfer waited on the peer past its stall window or its rate.
h1_transfer_expired :: proc(t: ^H1_Transfer, rate: i64) -> bool {
	return h1_transfer_left(t, rate) <= 0
}

// A read found nothing: past the stall window or the rate the body fails with
// .Deadline_Exceeded (408), else the connection waits for the peer.
h1_read_pending :: proc(c: ^H1_Server) -> Error {
	if h1_transfer_expired(&c._read, h1_transfer_rate(c, c._read_rate)) {
		return h1_body_fail(c, .Deadline_Exceeded, .Request_Timeout, .Deadline_Failed)
	}

	c._want_read = true
	return .Pending
}

// A response write the Stream refused: past the stall window or the rate the
// response fails with .Deadline_Exceeded, else error (.Pending) stands.
h1_write_refused :: proc(c: ^H1_Server, error: Error) -> Error {
	if error_is(error, .Pending) &&
	   h1_transfer_expired(&c._write, h1_transfer_rate(c, c._write_rate)) {
		return .Deadline_Exceeded
	}

	return error
}

// The connection yields now to wait on the peer: the wait is measured from
// here, not from the refused read or write before it, so what the handler did
// in between is never the peer's. Returns when the wait ends: the next tick
// (http.RATE_TICK on), or the moment it fails if nothing moves, if sooner.
h1_transfer_wait :: proc(c: ^H1_Server, t: ^H1_Transfer, rate: i64) -> Deadline {
	t.account.rate = rate
	http.rate_tick(&t.account, deadline_after(c._runtime, 0).at, true)
	wait := min(h1_transfer_left(t, rate), http.RATE_TICK)
	t.deadline = deadline_after(c._runtime, max(wait, time.Millisecond))
	return t.deadline
}

// The path and query of the head's request line in origin-form, as HTTP/2's
// and HTTP/3's :path carry them. An absolute-form target (RFC 9112 section
// 3.2.2) loses its scheme and authority, which request.authority holds: a
// handler that guards a path prefix sees "/admin" on every protocol, not
// "http://host/admin" over HTTP/1.1 only. An absolute-form with no path gets
// "/" (RFC 9110 section 4.2.3), allocated from allocator only when a query
// follows the authority directly; allocated says so, and the caller frees it.
h1_request_target :: proc(
	raw: string,
	allocator := context.allocator,
) -> (path: string, allocated: bool, err: mem.Allocator_Error) {
	line := raw[v1.request_leading_empty(raw):]

	// No request line holds a CR: the decoder refused one that does.
	if end := strings.index_byte(line, '\r'); end >= 0 {
		line = line[:end]
	}

	first := strings.index_byte(line, ' ')
	last := strings.last_index_byte(line, ' ')

	if first < 0 || last <= first {
		return "", false, nil
	}

	target := line[first + 1:last]

	if target == "*" || strings.has_prefix(target, "/") {
		return target, false, nil
	}

	scheme := strings.index(target, "://")

	if scheme < 0 {
		return target, false, nil
	}

	rest := target[scheme + 3:]
	end := strings.index_any(rest, "/?")

	switch {
	case end < 0:
		return "/", false, nil
	case rest[end] == '/':
		return rest[end:], false, nil
	}

	path, err = strings.concatenate({ "/", rest[end:] }, allocator)

	return path, err == nil, err
}

// The Upgrade field's value when a Connection field lists "upgrade". An
// HTTP/1.0 request's Upgrade field is ignored: a server MUST ignore it (RFC
// 9110 section 7.8), since an HTTP/1.0 proxy may have forwarded it without
// understanding Connection.
h1_request_upgrade :: proc(version: string, headers: []http.Header) -> string {
	if version == v1.HTTP_VERSION_1_0 {
		return ""
	}

	listed := false
	value := ""

	for header in headers {
		if http.ascii_equal_fold(header.name, "Upgrade") {
			value = http.trim_ows(header.value)
		}

		if !http.ascii_equal_fold(header.name, "Connection") {
			continue
		}

		remaining := header.value

		for token in strings.split_iterator(&remaining, ",") {
			listed = listed || http.ascii_equal_fold(http.trim_ows(token), "upgrade")
		}
	}

	return value if listed else ""
}

// A Connection field naming close, or one with a member that is not a token,
// closes after the exchange; empty members are ignored (RFC 9110 section
// 5.6.1). HTTP/1.0 closes too unless a Connection field
// names keep-alive, its persistence extension (RFC 9112 section 9.3 and
// Appendix C.2.2); h1_respond still closes one whose response has no length.
h1_request_wants_close :: proc(request: ^H1_Request) -> bool {
	keep_alive := false

	for header in request.headers {
		if !http.ascii_equal_fold(header.name, "Connection") {
			continue
		}

		remaining := header.value

		for token in strings.split_iterator(&remaining, ",") {
			value := http.trim_ows(token)

			if value == "" {
				continue
			}

			if !http.header_name_valid(value) || http.ascii_equal_fold(value, "close") {
				return true
			}

			keep_alive = keep_alive || http.ascii_equal_fold(value, "keep-alive")
		}
	}

	return request.version == v1.HTTP_VERSION_1_0 && !keep_alive
}

// The connection's scope: a child of server with limits, or, for zero limits,
// server itself (docs/configs.md section 2).
h1_server_open_connection :: proc(
	tree: ^budget.Scope_Tree,
	server: Budget_Scope,
	limits: Budget_Limits,
) -> Budget_Scope_Error {
	if limits == {} {
		return budget.scope_tree_share_connection(tree, server)
	}

	return budget.scope_tree_open_connection(tree, server, limits)
}
