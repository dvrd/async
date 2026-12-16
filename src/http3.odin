package async

// The HTTP/3 listener facade: the http/v3 capsule's QUIC listener driven by one
// task, which waits on the listener's UDP socket and its next timer instead of
// stepping it in a loop. The capsule does the protocol; this file runs a
// handler per request, answers with an exchange, accepts RFC 9220 tunnels and
// arms exactly the waits the listener needs, so an idle listener costs nothing
// until a datagram, a timer or a wake arrives.
//
// Saba's listener assigned the capsule's 24 Live_Config fields itself, stepped
// with a 1 ms sleep and converted requests and responses by hand; here the
// config has defaults, the listener waits on its socket and requests are
// converted by the facade.
//
// Lifetime, for one listener:
//
// - The task that owns the listener calls h3_server_begin, then
//   h3_server_resume on every resume and returns its result. Its on_cancel
//   returns h3_server_cancel. Once it is done (h3_server_resume returned
//   .Done, or on_cancel did) it calls h3_server_destroy.
// - Never copy or move an H3_Server after h3_server_begin.
// - The handler, every h3_ call and every tunnel step run only on the listener
//   task. Work done elsewhere hands its result back by waking that task
//   (h3_request_defer, or h3_server_wake).
//
// A listener of several sockets (H3_Server_Config.listeners) starts a task
// for each socket after the first, on another worker; each runs the handler
// for its connections with its own H3_Server, which the handler's h3_ calls
// take. Shutting down or cancelling the listener does the same to all of
// them, and its resume or on_cancel reports .Done once they all ended.
//
// The listener's socket stays the capsule's (it closes it). The task watches
// a duplicate of the descriptor, adopted into the runtime, with wait_datagram.

import "base:intrinsics"
import "base:sanitizer"
import "budget"
import "core:mem"
import "core:net"
import "core:strconv"
import "core:sync"
import "core:sys/posix"
import "core:time"
import http "http"
import http3 "http/v3"
import "quic"
import rt "runtime"

// A request of one H3_Server. QUIC stream ids repeat across connections, so
// it names the listener's record of the request, checked by generation: a
// stale id never reaches a later request.
H3_Stream_Id :: struct {
	_state:      rawptr,
	_generation: u64,
}

// Decides whether a request that arrived as 0-RTT early data may run before
// the handshake completes (RFC 8470). request is a view valid for this call
// only; its id is zero. Requires tickets with early data enabled.
H3_Early_Policy :: #type proc(request: ^H3_Request, user: rawptr) -> bool

// H3_Server_Config defaults, the capsule's own
// (http3.listener_config_default).
H3_DEFAULT_TIMEOUT :: 30 * time.Second
H3_DEFAULT_CONNECTIONS :: http3.LISTENER_CONNECTIONS
H3_DEFAULT_REQUEST_FIELDS :: http3.REQUEST_FIELDS
H3_DEFAULT_REQUEST_FIELD_BYTES :: http3.REQUEST_FIELD_BYTES
// The UDP receive buffer an H3_Server, or an H3_Pool's lane, asks for when
// receive_buffer_bytes is zero (4 MiB), the largest it may ask for, and the
// value that leaves the system's default.
H3_DEFAULT_RECEIVE_BUFFER_BYTES :: http3.LISTENER_RECEIVE_BUFFER
H3_MAX_RECEIVE_BUFFER_BYTES :: http3.LISTENER_RECEIVE_BUFFER_MAX
H3_RECEIVE_BUFFER_OFF :: http3.LISTENER_RECEIVE_BUFFER_OFF
// The request body an H3_Server takes when max_request_body_bytes is zero.
// Smaller than HTTP_DEFAULT_MAX_BODY_SIZE, the HTTP/1.1 and HTTP/2 default,
// because the HTTP/3 capsule buffers each request body whole before the
// handler reads it (docs/configs.md R2).
H3_DEFAULT_REQUEST_BODY_BYTES :: 64 * mem.Kilobyte
// The minimum-progress rule for responses (H3_Server_Config.
// response_min_rate, response_rate_grace): 500 octets a second after 20 s, as
// HTTP/2's for request bodies (H2_DEFAULT_BODY_MIN_RATE).
H3_DEFAULT_RESPONSE_MIN_RATE :: http3.RESPONSE_MIN_RATE
H3_DEFAULT_RESPONSE_RATE_GRACE :: http3.RESPONSE_RATE_GRACE
// The glitch budget (H3_Server_Config.unproductive_frames,
// unproductive_refill): 200 tokens refilled at 50 a second, as HTTP/2's
// (H2_SERVER_DEFAULT_LIMITS.unproductive_frames).
H3_DEFAULT_UNPRODUCTIVE_FRAMES :: http3.UNPRODUCTIVE_FRAMES
H3_DEFAULT_UNPRODUCTIVE_REFILL :: http3.UNPRODUCTIVE_REFILL
// Request streams a client may have open at once on one connection
// (H3_Server_Config.max_request_streams): 100 by default, the least RFC 9114
// section 6.1 says SHOULD be permitted, and at most 128.
H3_DEFAULT_REQUEST_STREAMS :: http3.REQUEST_STREAMS
H3_MAX_REQUEST_STREAMS :: http3.MAX_REQUEST_STREAMS
// Handlers one connection may have started and not finished by default: its
// request stream limit (max_request_streams). A request past it waits, its
// handler not started, until one returns .Done.
H3_CONNECTION_HANDLERS :: H3_DEFAULT_REQUEST_STREAMS

// The most listeners one H3_Server binds to its port
// (H3_Server_Config.listeners): a connection id names its listener in one
// byte.
H3_MAX_LISTENERS :: 256

// Settings for one listener. Zero values select the defaults named. Pointer
// fields are borrowed and must outlive the listener. The listener takes no
// budget scope: the capsule allocates through allocator only, bounded by
// max_connections, the request field limits and max_request_body_bytes.
H3_Server_Config :: struct {
	// The UDP endpoint to bind; port 0 picks one (h3_server_port).
	endpoint:                    net.Endpoint,
	// The certificates to serve and the callback choosing among them, as
	// Accept_TLS_Config's. One of the two is required.
	certificates:                []^Certificate,
	get_certificate:             Get_Certificate,
	get_certificate_user:        rawptr,
	// Zero is the capsule's 30 s.
	idle:                        H3_Idle_Config,
	// How long a handshake may take, and how long a request may: from its
	// first octet until its handler answered. Zero is H3_DEFAULT_TIMEOUT.
	// A request past it, whether the client never finished it or its
	// handler has not answered, is reset alone (H3_REQUEST_CANCELLED) and
	// released, as HTTP/2's response_timeout resets only its stream; the
	// connection and its other requests go on. With request_phases on, each
	// phase's budget bounds the request instead, the same way.
	handshake_timeout:           time.Duration,
	request_timeout:             time.Duration,
	// Per-phase request budgets; disabled by default.
	request_phases:              H3_Request_Phases,
	// How long a connection may hold no open request before it is closed
	// (GOAWAY, then H3_NO_ERROR), whatever QUIC PINGs arrive. Zero is the
	// idle timeout; negative turns it off. A full table also gives up its
	// quietest connection with no open request to a newcomer that proved its
	// address (a Retry); a connection with a request in flight is never given
	// up.
	request_idle_timeout:        time.Duration,
	// How long a connection takes new requests from its admission, as
	// Envoy's max_connection_duration: past it the listener sends it GOAWAY,
	// lets the requests in flight finish under their own timeouts and closes
	// it (H3_NO_ERROR) once none is left; the client opens a new connection
	// for the requests after. Zero is off; negative is .Invalid_Config.
	max_connection_duration:     time.Duration,
	// A response must average at least response_min_rate octets a second
	// once measured for response_rate_grace, or its stream is reset
	// (H3_REQUEST_CANCELLED) and the request closes (request.reset). Only
	// time the response has octets waiting that the peer's flow control or
	// the path holds back is measured: a handler with nothing ready is never
	// the slow side. Tunnels are exempt. A response that streams by design
	// (server-sent events) turns the rule off with h3_response_min_rate.
	// Zero is H3_DEFAULT_RESPONSE_MIN_RATE and H3_DEFAULT_RESPONSE_RATE_GRACE;
	// a negative response_min_rate turns the rule off.
	response_min_rate:           int,
	response_rate_grace:         time.Duration,
	// The per-connection budget of peer-provoked work that serves no
	// request: a request stream the peer resets or stops before its response
	// is done, a request turned away for want of a slot. unproductive_frames
	// is the burst, refilled at unproductive_refill tokens a second; a
	// connection that exhausts it is closed with H3_EXCESSIVE_LOAD (Rapid
	// Reset). Zero is H3_DEFAULT_UNPRODUCTIVE_FRAMES and
	// H3_DEFAULT_UNPRODUCTIVE_REFILL; a negative unproductive_frames turns it
	// off; a negative unproductive_refill, or one over a million a second, is
	// .Invalid_Config. Separately, a connection never has more than
	// max_request_streams handlers started and not finished, reset requests
	// included: a request past that waits.
	unproductive_frames:         int,
	unproductive_refill:         int,
	// Request streams a client may have open at once on one connection
	// (initial_max_streams_bidi, raised as they close), and the handlers one
	// connection may have started and not finished. Each costs the
	// connection a stream slot. Zero is H3_DEFAULT_REQUEST_STREAMS (100);
	// above H3_MAX_REQUEST_STREAMS or negative is .Invalid_Config. The
	// listener holds at most max_connections times as many handlers started
	// and not finished, those of closed connections included; a request past
	// that is answered 503 without starting one.
	max_request_streams:         int,
	// Connections each listener holds at once (see listeners), at most
	// 1,048,576; its table grows as they come.
	// Zero is H3_DEFAULT_CONNECTIONS.
	max_connections:             int,
	// UDP sockets bound to the port, each served by a listener on a worker
	// of its own, so HTTP/3 uses as many cores: the kernel spreads clients
	// among the sockets by address, and a connection whose client moves to
	// another address is handed back to its listener by connection id. The
	// handler then runs on each listener's task, at once. Zero is one;
	// Server_Config.http3 with zero is h3_default_listeners. At most
	// H3_MAX_LISTENERS and the runtime's workers.
	listeners:                   int,
	// Connections per peer address. Zero is no per-address limit
	// (max_connections still bounds them all). Off by default: a listener
	// behind a proxy or NAT sees many clients at one address. A host that
	// sees its clients' real addresses sets it to keep one address from
	// filling the table. It counts the address's connections on every
	// listener of the port (listeners).
	max_connections_per_address: int,
	// With retry set: the count above which new connections must answer a
	// Retry; zero is always. Without retry the listener keeps a random Retry
	// key of its own and challenges new connections only under pressure (a
	// full table, or unproven handshakes holding more than half of it); a
	// negative retry_above turns that off (a negative value with retry set is
	// .Invalid_Config). A listener behind a UDP load balancer that routes by
	// connection ID to several instances sets retry with a key they share, or
	// turns this off.
	retry_above:                 int,
	// The UDP receive buffer the listener asks its socket for, in bytes: a
	// burst of handshakes waits there while the listener is busy, and what
	// does not fit is dropped (Linux's default is about 208 KiB). Zero is
	// H3_DEFAULT_RECEIVE_BUFFER_BYTES; H3_RECEIVE_BUFFER_OFF leaves the
	// system's default; any other negative value, or one over
	// H3_MAX_RECEIVE_BUFFER_BYTES, is .Invalid_Config. Best effort: the
	// system caps it (net.core.rmem_max on Linux) and a refusal is no error.
	receive_buffer_bytes:        int,
	// The largest request body, at most HTTP_MAX_BODY_SIZE; a request that
	// declares or sends more is answered 413 without its handler. Zero is
	// H3_DEFAULT_REQUEST_BODY_BYTES.
	max_request_body_bytes:      i64,
	// Bounds of one request's field section: fields, and octets of names and
	// values together. A request over either is answered 431. Zero is
	// H3_DEFAULT_REQUEST_FIELDS and H3_DEFAULT_REQUEST_FIELD_BYTES.
	max_request_fields:          int,
	max_request_field_bytes:     int,
	// Session tickets (and early data), client certificates, stateless
	// resets and Retry tokens.
	tickets:                     ^Server_Ticket_Config,
	client_auth:                 ^Client_Auth_Config,
	reset:                       ^QUIC_Reset_Secrets,
	retry:                       ^QUIC_Retry_Tokens,
	early:                       H3_Early_Policy,
	early_user:                  rawptr,
	qpack:                       H3_Qpack_Config,
	// Send ECN marks when the path supports them.
	ecn:                         bool,
	// Advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220), so a client may
	// open tunnels with :protocol (h3_tunnel_accept). Every well-formed
	// :protocol reaches the handler, not only websocket (H3_Request.protocol):
	// a handler answers one it does not support with 501 (Not Implemented).
	// A plain CONNECT (no :protocol, a TCP tunnel) is answered 501 by the
	// capsule itself, as on HTTP/1.1 and HTTP/2; no handler sees it.
	enable_connect_protocol:     bool,
	// Never send 100 (Continue), as H1_Server_Config.no_continue. The zero
	// value sends it as soon as the head of a request that carries expect:
	// 100-continue is decoded, since the handler sees the request only once
	// its body is whole, unless the body or a response came first (RFC 9110
	// section 10.1.1).
	no_continue:                 bool,
	// Allocates the facade's request records; the capsule takes the same
	// allocator. It must be usable from any worker. Zero is context.allocator
	// at h3_server_begin.
	allocator:                   mem.Allocator,
	// The unified server sets these and a Server_Config that set them is
	// .Invalid_Config. Nil (a listener begun on its own) admits every new
	// connection. When admit returns true, release runs once, at the end of
	// the handshake or when the connection closes first.
	handshake_admit:             proc(user: rawptr) -> bool,
	handshake_release:           proc(user: rawptr),
	handshake_user:              rawptr,
	// The unified server sets these too, and a Server_Config that set them
	// is .Invalid_Config. request_pools: the request blocks and slot pages
	// its memory plan reserved (h3.request, h3.slot_page), each listener
	// taking from its worker's.
	// record_blocks: its request.block pools, where each request's record
	// arena takes its blocks (H3_Record._arena) from its listener's worker's.
	// Nil (a listener begun on its own): each request takes its request
	// block from allocator, and the listener keeps a pool of record blocks
	// of its own over allocator (H3_Server._blocks).
	request_pools:               ^H3_Request_Pools,
	record_blocks:               ^Block_Pools,
}

// The HTTP/3 listeners' request blocks and slot pages (plan 148): the
// h3.request and h3.slot_page pools of a server's memory plan, fixed and
// sharded on its region, pools[w - 1] worker w's. A listener takes from its
// worker's (http3.Live_Config.request_pool, page_pool); a block given back on
// another worker goes home, and one a worker lacks it takes from the
// overflow, so a listener reaches every block but the other workers' caches.
// The regions' bytes are counted on the gauge from init to destroy, as
// Block_Pools' are.
H3_Request_Pools :: struct {
	requests:  budget.Sharded_Pool,
	pages:     budget.Sharded_Pool,
	storage:   []budget.Block_Pool,
	allocator: mem.Allocator,
	gauge:     ^Load_Gauge,
	counted:   i64,
}

// Carves the pools from requests (the plan's h3.request slice, stride
// slots) and pages (its h3.slot_page slice), which must outlive them, for
// workers workers; storage for the workers' pools comes from allocator.
h3_request_pools_init :: proc(
	p: ^H3_Request_Pools,
	gauge: ^Load_Gauge,
	workers: int,
	requests: []u8,
	stride: int,
	pages: []u8,
	allocator: mem.Allocator,
) -> budget.Error {
	assert(workers > 0)
	assert(stride % budget.BLOCK_ALIGNMENT == 0)
	storage := make([]budget.Block_Pool, 2 * workers, allocator) or_return
	p^ = { storage = storage, allocator = allocator, gauge = gauge }
	initialized := budget.sharded_pool_init(&p.requests, requests, stride, storage[:workers])

	if initialized == .None {
		initialized = budget.sharded_pool_init(
			&p.pages,
			pages,
			http3.SLOT_PAGE_BYTES,
			storage[workers:],
		)
	}

	if initialized != .None {
		delete(storage, allocator)
		p^ = {}
		return initialized
	}

	p.counted = i64(len(requests) + len(pages))
	sync.atomic_add(&gauge.shards[0].bytes, p.counted)
	return nil
}

// Destroys the pools; the region stays its owner's. No block may be out.
h3_request_pools_destroy :: proc(p: ^H3_Request_Pools) {
	if p.storage == nil {
		return
	}

	budget.sharded_pool_destroy(&p.requests)
	budget.sharded_pool_destroy(&p.pages)
	sync.atomic_sub(&p.gauge.shards[0].bytes, p.counted)
	delete(p.storage, p.allocator)
	p^ = {}
}

// Worker worker's pools (one-based): its request blocks and its slot pages;
// nil without pools.
h3_request_pool_of :: proc(
	p: ^H3_Request_Pools,
	worker: int,
) -> (
	requests, pages: ^budget.Block_Pool,
) {
	if p == nil || p.storage == nil {
		return nil, nil
	}

	assert(worker >= 1)
	assert(worker <= len(p.requests.pools))
	return &p.requests.pools[worker - 1], &p.pages.pools[worker - 1]
}

// The least Server_Config.request_bytes whose request.large slot holds the
// largest allocation of a record (H3_Record) of listeners begun with config:
// the copy of a request's head and trailers (two field sections at the
// field limits, a cookie join's separators and its name), a field table
// for either, or an answer's names and values (http.MAX_HEADER_SIZE and its
// content-length), with the arena's block header and alignment, in whole
// REQUEST_BLOCK_BYTES.
h3_record_request_bytes :: proc(config: H3_Server_Config) -> int {
	live, _ := h3_listen_config_resolve(config)
	limit := http3.request_field_limit(live)
	octets := http3.request_field_bytes(live)
	copies := 2 * octets + 2 * limit + len("cookie")
	table := limit * size_of(http.Header)
	answer := max(http.MAX_HEADER_SIZE + 20, H3_RESPONSE_FIELDS * size_of(http3.Field))
	largest := max(copies, table, answer)
	need := budget.ARENA_BLOCK_HEADER + largest + budget.BLOCK_ALIGNMENT - 1

	return server_request_bytes(need)
}

// The bytes of one request block of listeners begun with config
// (http3.request_block_bytes of the capsule configuration it resolves to):
// the stride of the server's h3.request pool.
h3_request_block_bytes :: proc(config: H3_Server_Config) -> int {
	live, _ := h3_listen_config_resolve(config)

	return http3.request_block_bytes(live)
}

// One HTTP/3 listener. Never copy or move it after h3_server_begin.
H3_Server :: struct {
	_live:       http3.Server,
	_self:       ^H3_Server,
	_runtime:    ^Runtime,
	_task:       ^Task,
	// The listener socket's duplicate, adopted by _task: wait_datagram arms it.
	_watch:      Datagram_Socket,
	_signal:     Signal,
	_handler:    H3_Handler,
	_user:       rawptr,
	_config:     H3_Server_Config,
	// The record blocks of a listener whose config gives none
	// (record_blocks): spares over allocator, H3_RECORD_SPARES kept.
	_blocks:     budget.Block_Pool,
	_records:    [dynamic]^H3_Record,
	// The record whose handler runs now (h3_record_run), nil between runs.
	_handling:   ^H3_Record,
	// Records freed so far: a nested run restores the outer _handling only
	// when none was freed during it.
	_frees:      u64,
	// Handlers started and not finished, by the capsule's connection number
	// (max_request_streams); allocated at the first record.
	_handlers:   map[u64]int,
	// The same, over every connection, closed ones included: at most
	// h3_handlers_max.
	_started:    int,
	_generation: u64,
	_port:       int,
	// The smallest UDP receive buffer the system granted a listener of the
	// port (h3_server_stats): fixed once h3_server_begin returns.
	_granted:    int,
	// h3_server_wake, from any thread.
	_wake:       bool,
	// Something changed that the capsule sees only on its next step.
	_again:      bool,
	// Consecutive resumes that found a timer already due at _due_at, the
	// capsule's earliest timer (transport_now_us) then.
	_due:        int,
	_due_at:     i64,
	// h3_server_shutdown, from any thread: the flag, then its deadline.
	_shutdown:   bool,
	_stop_at:    i64,
	_stop_epoch: u64,
	// The task began draining (GOAWAY sent, new connections refused).
	_draining:   bool,
	// Why the listener closed itself (h3_server_failure); kept after close.
	_error:      Error,
	// h3_server_cancel closed it; h3_server_destroy frees the rest.
	_stopped:    bool,
	// The listeners of the port (H3_Server_Config.listeners). _first is the
	// one h3_server_begin started, on every listener of the port. On the
	// first: _shards[i] is listener i (its own entry at 0) until it stops,
	// and _running counts the others whose task has not ended, both under
	// _mutex.
	_first:      ^H3_Server,
	_shards:     []^H3_Server,
	_running:    int,
	_mutex:      sync.Mutex,
	// Last, so the release zeroes the record before it and leaves the gate
	// closed for a call still on its way in (any_thread_zero).
	_gate:       Any_Thread_Gate,
}

// The hooks of the capsule's listener get the address of _live.
#assert(offset_of(H3_Server, _live) == 0)

// A listener of the port other than the first (H3_Server_Config.listeners):
// a task of its own on its worker, which frees the shard when it ends
// (h3_shard_done).
H3_Shard :: struct {
	server:    H3_Server,
	task:      Task,
	allocator: mem.Allocator,
}

// One request as the handler sees it. Strings and headers belong to the
// listener and stay valid until the handler returns .Done.
H3_Request :: struct {
	id:             H3_Stream_Id,
	// Pseudo-headers. protocol is the :protocol of an extended CONNECT
	// (RFC 9220), "" otherwise: any token the client sent, websocket or
	// another (connect-udp, connect-ip). A handler that does not support it
	// answers 501 (Not Implemented, RFC 9110 section 15.6.2) with h3_respond
	// rather than h3_tunnel_accept. A handler that answers with an exchange
	// initialises it with .HEAD when method is "HEAD" and .GET otherwise.
	// authority is :authority, or the Host field of a request without one.
	method:         string,
	scheme:         string,
	authority:      string,
	path:           string,
	protocol:       string,
	// The regular header fields, lowercase as HTTP/3 sends them. Cookie
	// fields a client split arrive as one, joined with "; " (RFC 9114 section 4.2.1).
	headers:        []http.Header,
	// The request's trailer fields; nil when it had none.
	trailers:       []http.Header,
	// From content-length, or -1 when the request carried none.
	content_length: i64,
	peer:           net.Endpoint,
	// The client certificate the connection's handshake authenticated
	// (H3_Server_Config.client_auth), or the zero value.
	peer_identity:  Peer_Identity,
	// The request arrived as 0-RTT early data and the handshake has not
	// completed.
	early:          bool,
	// For the handler's per-request allocations. The listener has no
	// resource scope, so this is H3_Server_Config.allocator (the listener's
	// allocator), uncharged; the handler frees what it allocates.
	allocator:      mem.Allocator,
	// Free for the handler: its per-request state.
	user:           rawptr,
	// The stream ended: its response completed, or it was reset (reset is
	// then true). Nothing the handler does reaches the peer any more; the
	// listener stops using the exchange it was given. The handler releases
	// what it holds and returns .Done.
	closed:         bool,
	reset:          bool,
}

// Runs once a request is complete (an HTTP/3 request body arrives whole; an
// extended CONNECT runs at its headers) and again on every change of it:
// each step that services its connection (a datagram, a timer of it, a
// change made to it, at least every second) while it has not answered,
// h3_server_wake, exchange room after the listener sent a chunk, a Deferred
// completion, tunnel readiness when no step is attached, and close. It
// answers with h3_respond (now or on a later call) or h3_tunnel_accept.
//
// Return .Waiting until something changes, .Yield to run again in this
// resume, and .Done only once request.closed: an earlier .Done abandons the
// request, which resets its stream.
H3_Handler :: #type proc(l: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result

// An RFC 9220 tunnel: the DATA frames of one extended CONNECT stream as a byte
// stream. A small handle: copies are aliases, and every call checks it still
// names a live tunnel.
H3_Server_Tunnel :: struct {
	_listener:   ^H3_Server,
	_record:     ^H3_Record,
	_generation: u64,
}

// Steps a session over a tunnel (a websocket, say) on the listener task,
// whenever the tunnel's readiness changes and when it closes. It may call
// h3_tunnel_read, _write, _finish and _reset. .Done ends the tunnel's output
// and detaches it; .Yield runs it again in this resume.
H3_Server_Tunnel_Step :: #type proc(t: ^H3_Server_Tunnel, user: rawptr) -> Resume_Result

// Frees the buffers HTTP/3 takes for the calling thread the first time the
// thread sends or receives a QUIC datagram: the datagram scratch
// (quic.scratch_release, up to five of 64 KiB), the UDP batch
// (http3.udp_batch_release, 131 KiB) and the handshake's CRYPTO preview
// (http3.handshake_preview_release, 73 KiB). A thread of core:thread, the runtime's
// workers included, frees them by itself when it ends; a thread made some
// other way that ran an HTTP/3 client or listener calls this before it ends,
// with no HTTP/3 call of its own in progress. Safe to call again.
h3_thread_buffers_release :: proc() {
	quic.scratch_release()
	http3.udp_batch_release()
	http3.handshake_preview_release()
}

// Binds the listener and starts serving HTTP/3. task runs this call and owns
// the listener; handler runs on task for every request, with user. On error
// nothing was kept: .Invalid_Config for a configuration the capsule refuses,
// Bind_Error.Unknown (a net.Network_Error) when the endpoint cannot be bound
// (the capsule does not say why), .Unsupported_Operation where the
// listener's socket cannot be watched (Windows).
h3_server_begin :: proc(
	l: ^H3_Server,
	task: ^Task,
	config: H3_Server_Config,
	handler: H3_Handler,
	user: rawptr,
) -> Error {
	if l == nil || task == nil || task.runtime == nil || handler == nil {
		return General_Error.Invalid_Config
	}

	if l._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	// A failure of an earlier listener on l is not this one's.
	l._error = {}
	settings := config

	if settings.allocator.procedure == nil {
		settings.allocator = context.allocator
	}

	live, valid := h3_listen_config_resolve(settings)
	count := h3_listener_count(settings, task.runtime)

	if !valid || count < 1 {
		return General_Error.Invalid_Config
	}

	if error := h3_server_open(l, task, settings, live, handler, user, 0, count); error != nil {
		return error
	}

	if count > 1 {
		h3_shards_start(l, task, settings, live, count)
	}

	return {}
}

// The listeners settings asks for; zero when it asks for more than the
// runtime has workers.
h3_listener_count :: proc(settings: H3_Server_Config, runtime: ^Runtime) -> int {
	if settings.listeners == 0 {
		return 1
	}

	most := min(rt.worker_count(runtime), H3_MAX_LISTENERS)

	if settings.listeners < 0 || settings.listeners > most {
		return 0
	}

	return settings.listeners
}

// One listener per worker of runtime on Linux, which spreads a port's
// datagrams among its sockets by address; one elsewhere, where the socket
// bound last receives them all.
h3_default_listeners :: proc(runtime: ^Runtime) -> int {
	when ODIN_OS == .Linux {
		return min(rt.worker_count(runtime), H3_MAX_LISTENERS)
	} else {
		return 1
	}
}

// Binds listener shard of count (the first picks the port, the others bind
// the same one) and arms it for task, which may be another worker's. The
// listener is zero again on failure.
h3_server_open :: proc(
	l: ^H3_Server,
	task: ^Task,
	settings: H3_Server_Config,
	live_config: http3.Live_Config,
	handler: H3_Handler,
	user: rawptr,
	shard, count: int,
) -> Error {
	live := live_config
	l^ = {}
	l._self = l
	l._runtime = task.runtime
	l._task = task
	l._handler = handler
	l._user = user
	l._config = settings
	if settings.record_blocks == nil {
		blocks := budget.Block_Pool_Config {
			block_bytes = REQUEST_BLOCK_BYTES,
			keep        = H3_RECORD_SPARES,
			backing     = settings.allocator,
		}

		initialized := budget.block_pool_init(&l._blocks, blocks)
		assert(initialized == .None)
	}

	l._records = make([dynamic]^H3_Record, settings.allocator)
	live.on_request = h3_on_request
	live.on_request_user = l
	live.on_request_release = h3_on_release
	if settings.early != nil {
		live.early_request_policy = h3_on_early
		live.early_request_data = l
	}

	// The listener runs on its task's worker, and takes request blocks from
	// that worker's pool.
	live.request_pool, live.page_pool = h3_request_pool_of(
		settings.request_pools,
		int(task.affinity_worker),
	)
	l._live.config = live
	l._live.shard = shard
	l._live.shards = count

	context.allocator = settings.allocator
	port, listening := http3.listener_listen(&l._live)

	if !listening {
		http3.listener_close(&l._live)
		delete(l._records)
		l^ = {}
		// listener_listen answers a bool; its usual failure is the bind.
		return net.Bind_Error.Unknown
	}

	if count > 1 {
		l._live.hooks.forward = h3_forward
		l._live.hooks.address_count = h3_address_count
	}

	socket, _ := http3.listener_socket(&l._live)
	watch, watched := h3_duplicate(socket)

	if watched != nil {
		http3.listener_close(&l._live)
		delete(l._records)
		l^ = {}
		return watched
	}

	adopted, adopt_error := adopt_udp(l._runtime, task, watch)

	if adopt_error != nil {
		http3.listener_close(&l._live)
		delete(l._records)
		l^ = {}
		return error_from_runtime(adopt_error)
	}

	signal_error: Error
	l._signal, signal_error = signal_create(l._runtime, task)
	if signal_error != nil {
		http3.listener_close(&l._live)
		_ = close(adopted)
		delete(l._records)
		l^ = {}
		return signal_error
	}

	l._watch = adopted
	l._port = port
	l._granted = l._live.ln.receive_granted

	return {}
}

// Starts listeners 1 to count - 1 of first's port, each on the next worker
// after the one before. One that cannot start is left out: the kernel then
// spreads the port's datagrams among the others.
h3_shards_start :: proc(
	first: ^H3_Server,
	task: ^Task,
	settings: H3_Server_Config,
	live: http3.Live_Config,
	count: int,
) {
	assert(count > 1)

	shards, failed := make([]^H3_Server, count, settings.allocator)

	if failed != nil {
		return
	}

	first._shards = shards
	first._shards[0] = first
	first._first = first
	workers := rt.worker_count(first._runtime)
	config := settings
	config.endpoint.port = first._port
	bound := live
	bound.endpoint.port = first._port

	for index in 1 ..< count {
		shard, allocation := new(H3_Shard, settings.allocator)

		if allocation != nil {
			continue
		}

		shard.allocator = settings.allocator
		shard.task = {
			data      = shard,
			resume    = h3_shard_resume,
			on_cancel = h3_shard_cancel,
			on_done   = h3_shard_done,
		}

		worker := (int(task.affinity_worker) - 1 + index) % workers + 1

		if rt.register_on(first._runtime, &shard.task, worker) != nil {
			free(shard, settings.allocator)
			continue
		}

		server := &shard.server
		error := h3_server_open(
			server,
			&shard.task,
			config,
			bound,
			first._handler,
			first._user,
			index,
			count,
		)

		if error != nil {
			_ = rt.unregister(first._runtime, &shard.task)
			free(shard, settings.allocator)
			continue
		}

		server._first = first
		first._granted = min(first._granted, server._granted)
		sync.lock(&first._mutex)
		first._shards[index] = server
		first._running += 1
		sync.unlock(&first._mutex)
		wake(first._runtime, &shard.task)
	}
}

h3_shard_resume :: proc(data: rawptr) -> Resume_Result {
	shard := cast(^H3_Shard)data

	return h3_server_resume(&shard.server)
}

h3_shard_cancel :: proc(data: rawptr) -> Resume_Result {
	shard := cast(^H3_Shard)data

	return h3_server_cancel(&shard.server)
}

// Frees the shard, then tells the first listener, which waits for every
// shard to end before it does (h3_shards_ended).
h3_shard_done :: proc(data: rawptr) {
	shard := cast(^H3_Shard)data
	first := shard.server._first
	allocator := shard.allocator
	h3_server_destroy(&shard.server)
	free(shard, allocator)
	sync.lock(&first._mutex)
	first._running -= 1
	_ = signal_wake(first._signal)
	sync.unlock(&first._mutex)
}

// Whether every other listener of the port ended; true for a listener of its
// own.
h3_shards_ended :: proc(l: ^H3_Server) -> bool {
	if l._shards == nil {
		return true
	}

	sync.lock(&l._mutex)
	defer sync.unlock(&l._mutex)

	return l._running == 0
}

// The listener's forward hook: a datagram for a connection of another
// listener of the port goes to that listener's inbox, and wakes its task.
h3_forward :: proc(
	user: rawptr,
	shard: int,
	packet: []u8,
	from: net.Endpoint,
	metadata: net.UDP_Metadata,
) -> bool {
	l := cast(^H3_Server)user
	first := l._first

	if first == nil {
		return false
	}

	sync.lock(&first._mutex)
	defer sync.unlock(&first._mutex)
	target := first._shards[shard]

	if target == nil {
		return false
	}

	// A full inbox drops the datagram, as a full socket buffer would.
	if quic.listener_deliver(&target._live.ln, packet, from, metadata) {
		_ = signal_wake(target._signal)
	}

	return true
}

// The connections the port's other running listeners hold at the address
// with mark (quic.listener_address_mark), so max_connections_per_address
// counts across the port. From the asking listener's thread.
h3_address_count :: proc(user: rawptr, mark: u32) -> int {
	l := cast(^H3_Server)user
	first := l._first

	if first == nil {
		return 0
	}

	sync.lock(&first._mutex)
	defer sync.unlock(&first._mutex)
	count := 0

	for other in first._shards {
		if other != nil && other != l {
			count += quic.listener_address_marked(&other._live.ln, mark)
		}
	}

	return count
}

// What a listener reports of itself; h3_server_stats and server_h3_stats
// read it.
H3_Server_Stats :: struct {
	// The UDP receive buffer each listener of the port asked the system for
	// (receive_buffer_bytes; zero when it kept the system's), and the
	// smallest the system granted one of them, as the request size the
	// kernel's accounting corresponds to. Every listener asks for the same
	// size, and the kernel spreads the port's datagrams among their sockets,
	// so the smallest grant is where a burst is dropped first, and one
	// number compares with the one asked for. Under the wanted size, the
	// system capped or refused the request (net.core.rmem_max on Linux,
	// kern.ipc.maxsockbuf on macOS) and the kernel drops the datagrams a
	// burst brings past it. Both are fixed once h3_server_begin returns.
	receive_buffer_wanted:  int,
	receive_buffer_granted: int,
}

// The listener's stats. Zero before h3_server_begin binds it.
h3_server_stats :: proc(l: ^H3_Server) -> H3_Server_Stats {
	if !h3_server_valid(l) {
		return {}
	}

	return {
		receive_buffer_wanted = l._live.ln.receive_wanted,
		receive_buffer_granted = l._granted,
	}
}

// The UDP port the listener is bound to.
h3_server_port :: proc(l: ^H3_Server) -> int {
	if !h3_server_valid(l) {
		return 0
	}

	return l._port
}

// One resume of the listener task: steps the listener until its socket is
// drained, runs the handlers of requests that changed and steps attached
// tunnels, then arms wait_datagram on the socket (read, and write while a
// connection holds a datagram the socket refused) with the listener's next
// timer. Return its result from the task's resume.
h3_server_resume :: proc(l: ^H3_Server) -> Resume_Result {
	if !h3_server_valid(l) {
		return .Done
	}

	if !owner_resume(l._task, "h3_server_resume") {
		return .Done
	}

	if l._stopped {
		return h3_server_finish(l)
	}

	context.allocator = l._config.allocator
	h3_take_wake(l)

	stop: Deadline
	if intrinsics.atomic_load_explicit(&l._shutdown, .Acquire) {
		stop = {
			at    = intrinsics.atomic_load_explicit(&l._stop_at, .Relaxed),
			epoch = intrinsics.atomic_load_explicit(&l._stop_epoch, .Relaxed),
		}

		if !l._draining {
			l._draining = true
			http3.listener_drain(&l._live)
			// Every attached step runs again: a websocket session sees the
			// shutdown there and closes with 1001 (h3_tunnel_listener_draining).
			for rec in l._records {
				if rec.tunnel && rec.step != nil && !rec.step_done {
					rec.step_again = true
					h3_record_mark(rec)
				}
			}
		}
	}

	for pass in 0 ..< H3_PASSES {
		l._again = false
		alive, drained := http3.listener_step_drained(&l._live)

		if !alive {
			// The capsule's listener died (its socket failed); it answers a
			// bool, so the cause is unknown.
			if l._error == nil {
				l._error = net.Connection_Error.Invalid_Connection
			}

			return h3_server_finish(l)
		}

		ran := h3_run_changed(l)

		if h3_tunnels_due(l) {
			ran = true
		}

		if drained && !ran && !l._again {
			break
		}

		if pass == H3_PASSES - 1 {
			return .Yield
		}
	}

	if l._draining {
		// Every request finished and every connection closed, here and on
		// the port's other listeners, or the deadline passed: the listener
		// closes.
		finished := len(l._records) == 0 && !http3.listener_pending(&l._live)

		if finished && h3_shards_ended(l) { return h3_server_finish(l) }
		if stop != {} && deadline_expired(l._runtime, stop) { return h3_server_finish(l) }
	}

	due, armed, write := http3.listener_next_due(&l._live)
	wait: time.Duration

	if armed {
		wait = time.Duration(max(due - http3.transport_now_us(), 0)) * time.Microsecond
	}

	// Tunnel wake-ups and the shutdown deadline count as timers too.
	for rec in l._records {
		if rec.wake_at != {} {
			left := h3_deadline_left(l._runtime, rec.wake_at)

			if !armed || left < wait {
				wait, armed = left, true
			}
		}
	}

	if stop != {} {
		left := h3_deadline_left(l._runtime, stop)

		if !armed || left < wait {
			wait, armed = left, true
		}
	}

	if armed && wait <= 0 {
		if h3_due_again(l, due) {
			return .Yield
		}

		wait = time.Millisecond
	} else {
		l._due = 0
	}

	deadline: Deadline
	if armed {
		deadline = deadline_after(l._runtime, wait)
	}

	if intrinsics.atomic_load_explicit(&l._wake, .Relaxed) {
		return .Yield
	}

	error := wait_datagram(l._watch, true, write, deadline)

	switch error {
	case .Pending:
		return .Waiting
	case nil, .Deadline_Exceeded:
		// Readable, or a timer is due: step again.
		return .Yield
	}

	// The socket cannot be waited on any more: the listener closes, as
	// h3_server_cancel does, and h3_server_failure says why until
	// h3_server_destroy.
	l._error = error_from_runtime(error)

	return h3_server_finish(l)
}

// Closes the listener (h3_server_stop), which cancels the port's other
// listeners, and reports .Done once they all ended; until then .Waiting: the
// last to end wakes this task.
h3_server_finish :: proc(l: ^H3_Server) -> Resume_Result {
	h3_server_stop(l)

	return .Done if h3_shards_ended(l) else .Waiting
}

// Takes the listener out of its port's table before its socket and inbox go,
// so no other listener hands it a datagram after. The first listener also
// cancels the others still running.
h3_shards_leave :: proc(l: ^H3_Server) {
	first := l._first

	if first == nil {
		return
	}

	sync.lock(&first._mutex)
	defer sync.unlock(&first._mutex)
	first._shards[l._live.shard] = nil

	if l != first {
		return
	}

	for shard in first._shards {
		if shard != nil {
			_ = cancel(first._runtime, shard._task)
		}
	}
}

// Clears a wake from h3_server_wake. Work done on another thread may have
// changed any request in a way its handler is polled for, so the
// connection of every request (every record) is serviced at the next step;
// one without a request has nothing such work could change.
h3_take_wake :: proc(l: ^H3_Server) {
	if intrinsics.atomic_exchange_explicit(&l._wake, false, .Relaxed) {
		for rec in l._records {
			h3_record_mark(rec)
		}
	}
}

// Why the listener closed itself (docs/errors.md, section 2): a wait on its
// socket failed, or the capsule's listener died. nil while it runs and after
// a shutdown; kept after the failure until h3_server_destroy, which clears it
// with the rest.
h3_server_failure :: proc(l: ^H3_Server) -> Error {
	if l == nil {
		return nil
	}

	if l._self == l && !owner_or_idle(l._task, "h3_server_failure") {
		return nil
	}

	return l._error
}

// Wakes the listener task from any thread: its next resume steps the
// listener, servicing every connection that has a request dispatched to a
// handler (one the facade holds a record of), and runs every handler whose
// request changed or has not answered.
h3_server_wake :: proc(l: ^H3_Server) {
	if l == nil || !any_thread_enter(&l._gate) {
		return
	}

	defer any_thread_leave(&l._gate)
	if l._self != l {
		return
	}

	intrinsics.atomic_store_explicit(&l._wake, true, .Relaxed)
	_ = signal_wake(l._signal)
}

// Stops the listener from any thread: it takes no new request (each
// connection is sent GOAWAY, and a new connection is refused with
// CONNECTION_REFUSED), lets the open requests and tunnels finish until
// deadline, then closes as h3_server_cancel does; h3_server_resume returns
// .Done once it closed. A zero deadline waits for the open requests however
// long they take. A websocket session over one of its tunnels is closed with
// 1001 (going away) at once.
h3_server_shutdown :: proc(l: ^H3_Server, deadline: Deadline) {
	if l == nil || !any_thread_enter(&l._gate) {
		return
	}

	defer any_thread_leave(&l._gate)
	if l._self != l {
		return
	}

	if !intrinsics.atomic_load_explicit(&l._shutdown, .Acquire) {
		intrinsics.atomic_store_explicit(&l._stop_at, deadline.at, .Relaxed)
		intrinsics.atomic_store_explicit(&l._stop_epoch, deadline.epoch, .Relaxed)
		intrinsics.atomic_store_explicit(&l._shutdown, true, .Release)
	}

	h3_server_wake(l)

	if l._first == l {
		sync.lock(&l._mutex)
		defer sync.unlock(&l._mutex)

		for shard in l._shards[1:] {
			if shard != nil {
				h3_server_shutdown(shard, deadline)
			}
		}
	}
}

// Sets the minimum average rate this request's response must keep, in octets
// a second (H3_Server_Config.response_min_rate, with the listener's grace):
// a negative rate turns the rule off for this response, zero restores the
// listener's. For a response that streams by design, such as server-sent
// events whose client waits between messages. On the listener task.
h3_response_min_rate :: proc(l: ^H3_Server, id: H3_Stream_Id, rate: int) -> Error {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return error
	}

	if rec.request.closed {
		return h3_record_closed_error(rec)
	}

	rec.rate_override = rate
	if rec.capsule != nil {
		rec.capsule.response_min_rate = rate
		h3_record_mark(rec)
	}

	return {}
}

// The requests the listener holds: those whose handler has not finished,
// tunnels included. On the listener task.
h3_server_open_requests :: proc(l: ^H3_Server) -> int {
	if !h3_server_valid(l) || !owner_or_idle(l._task, "h3_server_open_requests") {
		return 0
	}

	return len(l._records)
}

// The task's on_cancel: closes the listener at once on its task. Every
// connection is told and closed (the capsule's socket first), then the
// duplicate the task waited on. Each handler that still holds a request runs
// once more with request.closed; the records are freed whatever it returns.
// Returns .Done once every listener of the port has ended
// (H3_Server_Config.listeners), and .Waiting until then: the last one to end
// wakes the task, and a later call returns .Done. Call h3_server_destroy only
// after .Done; with one listener the first call returns it.
h3_server_cancel :: proc(l: ^H3_Server) -> Resume_Result {
	if l == nil || l._self != l {
		return .Done
	}

	if !owner_resume(l._task, "h3_server_cancel") {
		return .Done
	}

	return h3_server_finish(l)
}

// Frees the listener on its task, closing it first as h3_server_cancel does
// when that has not run. The listener is zero after it.
h3_server_destroy :: proc(l: ^H3_Server) {
	if l == nil || l._self != l {
		return
	}

	if !owner_or_idle(l._task, "h3_server_destroy") {
		return
	}

	any_thread_close(&l._gate)
	h3_server_stop(l)
	// The owner destroys the first listener once it reported .Done.
	assert(h3_shards_ended(l))
	context.allocator = l._config.allocator
	// Every record is freed (h3_server_stop): no block is out.
	budget.block_pool_destroy(&l._blocks)
	delete(l._records)
	delete(l._handlers)
	delete(l._shards)
	if l._signal != {} {
		signal_detach(l._signal)
		signal_release(&l._signal)
	}

	any_thread_zero(l, offset_of(H3_Server, _gate))
}

// The closing half of h3_server_cancel and h3_server_destroy, once.
h3_server_stop :: proc(l: ^H3_Server) {
	if l._stopped {
		return
	}

	l._stopped = true
	context.allocator = l._config.allocator
	h3_shards_leave(l)
	http3.listener_close(&l._live)
	_ = close(l._watch)
	// h3_record_free removes the record from l._records, so take the first
	// each time rather than ranging over a slice that shrinks under the loop.
	for len(l._records) > 0 {
		rec := l._records[0]
		h3_record_closed(rec, true)
		if rec.reason == nil {
			rec.reason = l._error if l._error != nil else .Host_Cancelled
		}

		if !rec.handler_done && l._handler != nil {
			_ = l._handler(l, &rec.request, l._user)
		}

		h3_record_free(l, rec)
	}
}

// Reads request body bytes into buffer and returns their count. HTTP/3
// delivers a body whole before the handler runs, so this never waits: it reads
// out of the delivered body. .EOF: the body ended. .Handle_Closed: the stream
// closed; .Peer_Reset: it was reset. .Wrong_Phase for a tunnel
// (h3_tunnel_read).
h3_request_read :: proc(l: ^H3_Server, id: H3_Stream_Id, buffer: []u8) -> (int, Error) {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return 0, error
	}

	if rec.request.closed || rec.capsule == nil {
		return 0, h3_record_closed_error(rec)
	}

	if rec.request.protocol != "" {
		return 0, .Wrong_Phase
	}

	body := rec.capsule.body

	if rec.body_at >= len(body) {
		return 0, .EOF
	}

	n := copy(buffer, body[rec.body_at:])
	rec.body_at += n

	return n, {}
}

// The request's trailer fields; nil when it had none.
h3_request_trailers :: proc(l: ^H3_Server, id: H3_Stream_Id) -> []http.Header {
	if h3_server_valid(l) && !owner_or_idle(l._task, "h3_request_trailers") {
		return nil
	}

	rec, error := h3_record_get(l, id)

	if error != nil {
		return nil
	}

	return rec.request.trailers
}

// A producer for work on another thread that answers this request: the
// request's one Deferred, begun on the listener task at the first call. Hand
// the producer to the worker; its deferred_producer_complete wakes the listener, whose
// resume sees the completion and calls the handler again, which then answers
// on the listener task. Each call returns a new producer; release each with
// deferred_producer_release. The Deferred ends when the request's record is
// freed: a later completion wakes nothing.
h3_request_defer :: proc(l: ^H3_Server, id: H3_Stream_Id) -> (Deferred_Producer, Error) {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return {}, error
	}

	if rec.request.closed {
		return {}, h3_record_closed_error(rec)
	}

	if !rec.deferred_begun {
		if begun := deferred_begin(&rec.deferred, l._runtime, l._task); begun != nil {
			return {}, begun
		}

		rec.deferred_begun = true
	}

	return deferred_producer(&rec.deferred)
}

// Answers the request with x, whose head is committed (exchange_respond) and
// whose body the handler goes on submitting. The listener sends the head
// (names lowercased, the fields HTTP/3 forbids and content-length dropped,
// content-length written from the head), then each body chunk, releasing it
// and calling the handler for more, then FIN once x is Finishing, and
// completes x. .Wrong_Phase: the request was answered, or x is not producing
// or has no head. .Invalid_Config: its status is outside 200-599, or a header
// name or value is not valid HTTP; .Capacity: more fields than a response
// holds (H3_RESPONSE_FIELDS), or a section whose QPACK block could pass
// http3.RESPONSE_BLOCK_BYTES (nothing was sent).
//
// x stays the caller's: keep it alive until request.closed, then destroy it.
// The head's fields are copied at the call. A cancelled or failed x resets the
// stream; cancelled or failed before the listener sent the head, no head is
// sent.
h3_respond :: proc(l: ^H3_Server, id: H3_Stream_Id, x: ^Exchange_Body) -> Error {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return error
	}

	if x == nil {
		return General_Error.Invalid_Config
	}

	if rec.request.closed || rec.capsule == nil {
		return h3_record_closed_error(rec)
	}

	if rec.exchange != nil || rec.answered {
		return .Wrong_Phase
	}

	if x.state != .Producing && x.state != .Finishing {
		return .Wrong_Phase
	}

	head, have := exchange_head(x)

	if !have {
		return .Wrong_Phase
	}

	if head.status < 200 || head.status > 599 {
		return General_Error.Invalid_Config
	}

	if built := h3_record_fields(
		rec,
		head.headers,
		head.content_length,
		head.status,
		rec.request.method,
		true,
	);
	   built != nil {
		return built
	}

	rec.exchange = x
	rec.status = head.status
	rec.answered = true
	rec.offset = 0
	h3_record_mark(rec)

	return {}
}

// Accepts an extended CONNECT request (RFC 9220) as a tunnel: sends a 2xx head
// with headers (filtered and checked like a response head) and fills out. A
// request that is not an extended CONNECT, or one already answered, is
// .Wrong_Phase; a status outside 200-299 .Invalid_Config (answer those with
// h3_respond); more fields than a response holds, names and values longer
// than HTTP_MAX_HEADER_SIZE, or a section whose QPACK block could pass
// http3.RESPONSE_BLOCK_BYTES, .Capacity. headers is copied: the caller may
// free it when the call returns.
h3_tunnel_accept :: proc(
	l: ^H3_Server,
	id: H3_Stream_Id,
	status: int,
	headers: []http.Header,
	out: ^H3_Server_Tunnel,
) -> Error {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return error
	}

	if out == nil || status < 200 || status > 299 {
		return General_Error.Invalid_Config
	}

	if rec.request.protocol == "" {
		return .Wrong_Phase
	}

	if rec.request.closed || rec.capsule == nil || rec.connect == nil {
		return h3_record_closed_error(rec)
	}

	if rec.exchange != nil || rec.answered {
		return .Wrong_Phase
	}

	if built := h3_record_fields(rec, headers, -1, status, "", false); built != nil {
		return built
	}

	rec.status = status
	rec.answered = true
	rec.tunnel = true
	rec.view = {
		_listener   = l,
		_record     = rec,
		_generation = rec.generation,
	}

	out^ = rec.view
	h3_record_mark(rec)

	return {}
}

// Reads tunnel bytes into buffer. .Pending: nothing buffered yet.
// .EOF: the peer finished. .Peer_Reset: the peer reset the stream.
// .Handle_Closed: the tunnel closed here.
h3_server_tunnel_read :: proc(t: ^H3_Server_Tunnel, buffer: []u8) -> (int, Error) {
	rec, error := h3_tunnel_record(t)

	if error != nil {
		return 0, error
	}

	n, status := http3.connect_read(rec.connect, buffer)

	if n > 0 {
		// Room in the input: what the peer sent behind it is parsed on the
		// next listener step, which nothing else would ask for.
		h3_record_mark(rec)
	}

	if status == .End {
		// The peer's end, whether or not this side finished.
		return 0, .EOF
	}

	return n, h3_tunnel_error(rec, status)
}

// Queues a prefix of data on the tunnel and returns its length: as much as
// the tunnel's output buffer takes now (h3_tunnel_writable). .Pending: the
// buffer is full; the tunnel's readiness changes when it drained. .Handle_Closed
// after h3_tunnel_finish or a reset here; .Peer_Reset after a peer reset.
h3_server_tunnel_write :: proc(t: ^H3_Server_Tunnel, data: []u8) -> (int, Error) {
	rec, error := h3_tunnel_record(t)

	if error != nil {
		return 0, error
	}

	if rec.finished {
		return 0, .Handle_Closed
	}

	total := 0

	for total < len(data) {
		n, status := http3.connect_write(rec.connect, data[total:])

		if status == .Pending || (status == .None && n == 0) {
			break
		}

		if status != .None {
			if total > 0 {
				break
			}

			return 0, h3_tunnel_error(rec, status)
		}

		total += n
	}

	if total == 0 && len(data) > 0 {
		return 0, .Pending
	}

	h3_record_mark(rec)

	return total, {}
}

// Ends the tunnel's output with FIN once the queued bytes left. Reading goes
// on until the peer finishes too; the tunnel closes once both sides finished.
h3_server_tunnel_finish :: proc(t: ^H3_Server_Tunnel) -> Error {
	rec, error := h3_tunnel_record(t)

	if error != nil {
		return error
	}

	if rec.finished {
		return {}
	}

	if status := http3.connect_finish(rec.connect); status != .None {
		return h3_tunnel_error(rec, status)
	}

	rec.finished = true
	h3_record_mark(rec)

	return {}
}

// Resets the tunnel's stream with code (an HTTP/3 application error code)
// and closes the tunnel. Unread input is dropped.
h3_server_tunnel_reset :: proc(t: ^H3_Server_Tunnel, code: u64) {
	if !h3_server_tunnel_owner_or_idle(t, "h3_server_tunnel_reset") {
		return
	}

	rec, error := h3_tunnel_record(t)

	if error != nil {
		return
	}

	rec.reset_sent = true
	http3.connect_reset_code(rec.connect, code)
	h3_record_mark(rec)
}

// The input buffered and not yet read, and whether the peer finished after it.
h3_server_tunnel_readable :: proc(t: ^H3_Server_Tunnel) -> (bytes: int, remote_fin: bool) {
	if !h3_server_tunnel_owner_or_idle(t, "h3_server_tunnel_readable") {
		return 0, false
	}

	rec, error := h3_tunnel_record(t)

	if error != nil {
		return 0, false
	}

	readable, _, fin, _ := http3.connect_stream_status(rec.connect)

	return readable, fin
}

// The bytes h3_tunnel_write takes now; 0 once the output ended.
h3_server_tunnel_writable :: proc(t: ^H3_Server_Tunnel) -> int {
	if !h3_server_tunnel_owner_or_idle(t, "h3_server_tunnel_writable") {
		return 0
	}

	rec, error := h3_tunnel_record(t)

	if error != nil || rec.finished {
		return 0
	}

	_, writable, _, _ := http3.connect_stream_status(rec.connect)

	return writable
}

// Attaches step: the listener runs it on its task from the tunnel's stream
// callback whenever the tunnel's readiness changes, and once more when the
// tunnel closes. Nil detaches; the handler then runs on readiness changes.
h3_server_tunnel_attach :: proc(t: ^H3_Server_Tunnel, step: H3_Server_Tunnel_Step, user: rawptr) {
	if !h3_server_tunnel_owner_or_idle(t, "h3_server_tunnel_attach") {
		return
	}

	rec, error := h3_tunnel_record(t)

	if error != nil {
		return
	}

	rec.step, rec.step_user = step, user
	rec.step_again = true
	h3_record_mark(rec)
}

// Steps the tunnel at deadline even when nothing else changes: the listener
// folds it into its wait, then runs the attached step (or the handler, with
// no step) and clears it. A zero Deadline clears it; one already past steps
// the tunnel on the next listener resume (so does a send made outside the
// step, followed by this call).
h3_server_tunnel_wake_at :: proc(t: ^H3_Server_Tunnel, deadline: Deadline) {
	if !h3_server_tunnel_owner_or_idle(t, "h3_server_tunnel_wake_at") {
		return
	}

	rec, error := h3_tunnel_record(t)

	if error != nil {
		return
	}

	rec.wake_at = deadline
	if deadline != {} && deadline_expired(rec.listener._runtime, deadline) {
		h3_record_mark(rec)
	}
}

// The tunnel procedures, over every tunnel type.
h3_tunnel_read :: proc {
	h3_server_tunnel_read,
	h3_client_tunnel_read,
}

h3_tunnel_write :: proc {
	h3_server_tunnel_write,
	h3_client_tunnel_write,
}

h3_tunnel_finish :: proc {
	h3_server_tunnel_finish,
	h3_client_tunnel_finish,
}

h3_tunnel_reset :: proc {
	h3_server_tunnel_reset,
	h3_client_tunnel_reset,
}

h3_tunnel_readable :: proc {
	h3_server_tunnel_readable,
	h3_client_tunnel_readable,
}

h3_tunnel_writable :: proc {
	h3_server_tunnel_writable,
	h3_client_tunnel_writable,
}

h3_tunnel_attach :: proc {
	h3_server_tunnel_attach,
	h3_client_tunnel_attach,
}

h3_tunnel_wake_at :: proc {
	h3_server_tunnel_wake_at,
	h3_client_tunnel_wake_at,
}

// ---------------------------------------------------------------------------
// Internals.

H3_PASSES :: 8
H3_HANDLER_YIELDS :: 4
H3_DUE_YIELDS :: 4
// Response fields one answer carries; the capsule takes 63 besides :status.
H3_RESPONSE_FIELDS :: http3.RESPONSE_FIELDS
// The most bytes one record's arena holds: the record and the copies of a
// request head at the capsule's largest field limits, its trailers, and an
// answer's fields at http.MAX_HEADER_SIZE, with room to answer again.
H3_RECORD_ARENA_BYTES :: 256 * 1024
// The record blocks a listener without the unified server's keeps spare
// (H3_Server._blocks).
H3_RECORD_SPARES :: 64

// The pool a new record's arena takes its blocks from: the request.block
// pool of the listener's worker (record_blocks), or the listener's own.
// nil when the unified server's has none for this worker.
h3_record_pool :: proc(l: ^H3_Server) -> ^budget.Block_Pool {
	if l._config.record_blocks != nil {
		return block_pools_current(l._config.record_blocks)
	}

	return &l._blocks
}

// The allocator of a request's record (H3_Record._arena): memory freed with
// the record, when its handler is done, on the listener's task. The unified
// server's Server_Request of the request lives there.
h3_request_allocator :: proc(request: ^H3_Request) -> mem.Allocator {
	rec := container_of(request, H3_Record, "request")

	assert(rec.listener != nil)
	return budget.arena_allocator(&rec._arena)
}

// The facade's record of one request, in Server_Request.user_data while the
// capsule holds the request. It lives in its own arena (_arena), over its
// listener's record blocks (h3_record_pool), with everything it holds: the
// request's strings and fields copied from the capsule, its answer's fields,
// and the unified server's Server_Request (h3_request_allocator). Freeing the
// record gives the arena's blocks back.
H3_Record :: struct {
	_arena:              budget.Arena,
	listener:            ^H3_Server,
	generation:          u64,
	request:             H3_Request,
	// The capsule's request and response, nil once it released them.
	capsule:             ^http3.Server_Request,
	connect:             ^http3.Connect_Stream,
	storage:             []u8,
	headers:             []http.Header,
	trailers:            []http.Header,
	body_at:             int,
	// The answer: response fields (names lowercased into names), its status.
	fields:              []http3.Field,
	names:               []u8,
	status:              int,
	answered:            bool,
	// The capsule took the answer (on_request returned .Ready).
	ready:               bool,
	exchange:            ^Exchange_Body,
	// Bytes of the exchange's front chunk already handed to the capsule.
	offset:              int,
	tunnel:              bool,
	view:                H3_Server_Tunnel,
	step:                H3_Server_Tunnel_Step,
	step_user:           rawptr,
	step_again:          bool,
	step_done:           bool,
	finished:            bool,
	reset_sent:          bool,
	// Why the request closed, once it closed with a reset (h3_release_error).
	reason:              Error,
	readiness:           H3_Readiness,
	// Call the handler at the next handler pass.
	dirty:               bool,
	// h3_stream_next last found the exchange with nothing to hand over; read
	// beside dirty on every pass.
	drained:             bool,
	// The handler returned .Done: before close (abandoned), or after.
	handler_done:        bool,
	abandoned:           bool,
	deferred:            Deferred,
	deferred_begun:      bool,
	// h3_tunnel_wake_at.
	wake_at:             Deadline,
	// h3_response_min_rate: zero is the listener's.
	rate_override:       int,
	// The capsule's number for the request's connection
	// (http3.Server_Request.connection), and whether the record counts in
	// H3_Server._handlers (its handler started and has not finished).
	connection:          u64,
	counted:             bool,
}

H3_Readiness :: struct {
	readable, writable:            int,
	remote_fin, cancelled, closed: bool,
}

// True once the listener that owns the tunnel is shutting down
// (h3_server_shutdown): a websocket session over it closes with 1001.
h3_tunnel_listener_draining :: proc(t: ^H3_Server_Tunnel) -> bool {
	rec, error := h3_tunnel_record(t)

	return error == nil && rec.listener._draining
}

// Tunnels whose h3_tunnel_wake_at deadline passed: the step runs at the
// next listener step (the handler, without a step). True when any was due.
// Whether a resume that found a timer already due steps again at once. A
// listener serving many paced connections finds one due on every resume, each
// a later one than the last: it is making progress and steps again. Only a
// timer the capsule left due across H3_DUE_YIELDS resumes, its earliest time
// unmoved, makes it sleep a millisecond rather than spin. due is the
// capsule's earliest timer (listener_next_due).
h3_due_again :: proc(l: ^H3_Server, due: i64) -> bool {
	if due != l._due_at {
		l._due_at = due
		l._due = 0
	}

	if l._due < H3_DUE_YIELDS {
		l._due += 1
		return true
	}

	return false
}

h3_tunnels_due :: proc(l: ^H3_Server) -> bool {
	due := false

	for rec in l._records {
		if rec.wake_at == {} || !deadline_expired(l._runtime, rec.wake_at) {
			continue
		}

		rec.wake_at = {}
		due = true
		if rec.step != nil && !rec.step_done {
			rec.step_again = true
			h3_record_mark(rec)
		} else {
			rec.dirty = true
		}
	}

	return due
}

// What is left until d; zero once it passed.
h3_deadline_left :: proc(r: ^Runtime, d: Deadline) -> time.Duration {
	if deadline_expired(r, d) {
		return 0
	}

	now := deadline_after(r, 0)

	return time.Duration(max(d.at - now.at, 0))
}

// The capsule configuration for config: defaults for zero values. False when
// the capsule would refuse it.
h3_listen_config_resolve :: proc(config: H3_Server_Config) -> (http3.Live_Config, bool) {
	live := http3.listener_config_default()
	live.endpoint = config.endpoint
	live.certificates = config.certificates
	live.get_certificate = config.get_certificate
	live.get_certificate_user = config.get_certificate_user
	if config.idle != {} {
		live.idle = config.idle
	}

	live.handshake_timeout =
		config.handshake_timeout if config.handshake_timeout != 0 else H3_DEFAULT_TIMEOUT
	live.request_timeout =
		config.request_timeout if config.request_timeout != 0 else H3_DEFAULT_TIMEOUT
	live.request_phases = config.request_phases
	live.request_idle_timeout = config.request_idle_timeout
	live.max_connection_duration = config.max_connection_duration
	live.response_min_rate = config.response_min_rate
	live.response_rate_grace = config.response_rate_grace
	live.unproductive_frames = config.unproductive_frames
	live.unproductive_refill = config.unproductive_refill
	live.max_connections =
		config.max_connections if config.max_connections != 0 else H3_DEFAULT_CONNECTIONS
	live.max_connections_per_address = config.max_connections_per_address
	live.retry_above = config.retry_above
	live.receive_buffer_bytes = config.receive_buffer_bytes
	body :=
		config.max_request_body_bytes if config.max_request_body_bytes != 0 else
		H3_DEFAULT_REQUEST_BODY_BYTES
	live.max_request_body = int(min(max(body, 0), http.MAX_BODY_SIZE))
	live.max_request_fields =
		config.max_request_fields if config.max_request_fields != 0 else H3_DEFAULT_REQUEST_FIELDS
	live.max_request_field_bytes =
		config.max_request_field_bytes if config.max_request_field_bytes != 0 else
		H3_DEFAULT_REQUEST_FIELD_BYTES
	live.max_request_streams =
		config.max_request_streams if config.max_request_streams != 0 else
		H3_DEFAULT_REQUEST_STREAMS
	live.tickets = config.tickets
	live.client_auth = config.client_auth
	live.reset = config.reset
	live.retry = config.retry
	live.qpack = config.qpack
	live.ecn = config.ecn
	live.enable_connect_protocol = config.enable_connect_protocol
	live.no_continue = config.no_continue
	live.handshake_admit = config.handshake_admit
	live.handshake_release = config.handshake_release
	live.handshake_user = config.handshake_user
	// Every change this facade makes to a request between steps marks its
	// connection (h3_record_mark), so a connection holding requests that
	// did not change is passed by.
	live.marks_changes = true
	if config.early != nil {
		// Checked against the tickets as the listener will see it.
		live.early_request_policy = h3_on_early
	}

	valid :=
		config.endpoint.address != nil &&
		config.request_timeout >= 0 &&
		config.max_request_body_bytes >= 0 &&
		config.max_request_body_bytes <= http.MAX_BODY_SIZE &&
		http3.live_config_valid(live)
	live.early_request_policy = nil

	return live, valid
}

// The handlers one connection may have started and not finished: its
// request stream limit.
h3_request_streams :: proc(config: H3_Server_Config) -> int {
	return config.max_request_streams if config.max_request_streams > 0 else
		H3_DEFAULT_REQUEST_STREAMS
}

// The handlers a listener may have started and not finished: as many as a
// full table of connections may each have (max_connections times
// max_request_streams). A handler that outlives its connection still counts,
// so a client that closes and reopens connections against a slow handler
// cannot grow the records past what a full table holds.
h3_handlers_max :: proc(config: H3_Server_Config) -> int {
	connections :=
		config.max_connections if config.max_connections != 0 else H3_DEFAULT_CONNECTIONS

	return connections * h3_request_streams(config)
}

h3_server_valid :: proc(l: ^H3_Server) -> bool {
	return l != nil && l._self == l
}

// A close-on-exec duplicate of socket for the runtime to watch.
h3_duplicate :: proc(socket: net.UDP_Socket) -> (net.UDP_Socket, Error) {
	when ODIN_OS == .Windows {
		return {}, .Unsupported_Operation
	} else {
		fd := posix.fcntl(posix.FD(socket), .DUPFD_CLOEXEC, i32(0))

		if fd < 0 {
			return {}, Platform_Error(i32(posix.errno()))
		}

		return net.UDP_Socket(fd), {}
	}
}

// The record id names, on the listener task.
h3_record_get :: proc(l: ^H3_Server, id: H3_Stream_Id) -> (^H3_Record, Error) {
	if !h3_server_valid(l) {
		return nil, .Not_Initialized
	}

	if !is_current_task(l._task) {
		return nil, .Wrong_Task
	}

	// The record whose handler runs is live: a handler answering its own
	// request (response_send, the common case) finds it without a scan.
	if running := l._handling; running != nil {
		if rawptr(running) == id._state && running.generation == id._generation {
			return running, {}
		}
	}

	if id._state != nil {
		for rec in l._records {
			if rawptr(rec) == id._state && rec.generation == id._generation {
				return rec, {}
			}
		}
	}

	// A stale or zero id: the record was freed (its handler returned .Done).
	return nil, .Not_Initialized
}

// Why a closed request closed: .Handle_Closed when it ended here (it
// completed, or this side reset it). A reset says why: .Peer_Reset (the
// peer's), .Deadline_Exceeded (a deadline of the server), .Host_Cancelled (the
// handler's cancel or failure, or the server's stop), protocol_failed() (the
// peer sent invalid data), mem.Allocator_Error.Out_Of_Memory, or the
// connection's Error (internal_fault(.Invalid_Connection) when it is not
// known). .Peer_Reset when the capsule gave no reason.
h3_record_closed_error :: proc(rec: ^H3_Record) -> Error {
	if !rec.request.reset || rec.reset_sent {
		return .Handle_Closed
	}

	if rec.reason != nil {
		return rec.reason
	}

	return .Peer_Reset
}

// The root Error for a capsule release: nil when the request completed.
h3_release_error :: proc(l: ^H3_Server, r: ^http3.Server_Request) -> Error {
	switch r.release_reason {
	case .Completed:
		return nil
	case .Peer_Reset:
		return .Peer_Reset
	case .Deadline:
		return .Deadline_Exceeded
	case .Handler:
		return .Host_Cancelled
	case .Local:
		return mem.Allocator_Error.Out_Of_Memory
	case .Malformed:
		return protocol_failed()
	case .Peer_Closed:
		// The peer closed the connection cleanly (docs/errors.md row 12), as
		// the client reports a clean close before the response.
		return .EOF
	case .Rejected:
		// Refused by this side before processing, while the connection
		// drains.
		return .Host_Cancelled
	case .Connection:
		if l._stopped {
			return l._error if l._error != nil else .Host_Cancelled
		}

		// The connection failed under the request: a transport failure
		// (docs/errors.md row 20), as the client reports its lane's. The
		// capsule reports no core:net cause; this is the one core:net names
		// for a "connection" refused or closed due to an error.
		return net.UDP_Recv_Error.Connection_Refused
	}

	return nil
}

// owner_or_idle for a server tunnel's listener task.
h3_server_tunnel_owner_or_idle :: proc(t: ^H3_Server_Tunnel, name: string) -> bool {
	if t == nil || !h3_server_valid(t._listener) {
		return true
	}

	return owner_or_idle(t._listener._task, name)
}

h3_tunnel_record :: proc(t: ^H3_Server_Tunnel) -> (^H3_Record, Error) {
	if t == nil {
		return nil, .Not_Initialized
	}

	rec, error := h3_record_get(t._listener, { t._record, t._generation })

	if error != nil {
		return nil, error
	}

	if !rec.tunnel {
		return nil, .Wrong_Phase
	}

	if rec.connect == nil {
		return nil, h3_record_closed_error(rec)
	}

	return rec, {}
}

// The facade error for a tunnel I/O status.
h3_tunnel_error :: proc(rec: ^H3_Record, status: http3.Connect_IO_Status) -> Error {
	switch status {
	case .None:
		return {}
	case .Pending:
		return .Pending
	case .End:
		if rec.finished {
			// Writing after h3_tunnel_finish; reading past the peer's end.
			return .Wrong_Phase
		}

		return .EOF
	case .Cancelled:
		if rec.reset_sent {
			return .Handle_Closed
		}

		return .Peer_Reset
	case .Failed:
	}

	// The capsule's stream failed under the tunnel (its connection).
	return internal_fault(.Invalid_Connection)
}

// A record for the capsule's request, in an arena of its own: the strings
// and fields copied, so they outlive the capsule's slot. nil when the
// listener's record blocks are all taken, or its handlers are.
h3_record_open :: proc(l: ^H3_Server, r: ^http3.Server_Request) -> ^H3_Record {
	rec := h3_record_new(l)

	if rec == nil {
		return nil
	}

	allocator := budget.arena_allocator(&rec._arena)

	// The cookie fields become one, at the place of the first (RFC 9114
	// section 4.2.1).
	bytes := len(r.method) + len(r.target) + len(r.authority) + len(r.scheme) + len(r.protocol)
	count := 0

	for field in r.headers {
		if field.name != "cookie" {
			count += 1
			bytes += len(field.name) + len(field.value)
		}
	}

	cookies, joined := request_cookies_size(r.headers)

	if cookies > 0 {
		count += 1
		bytes += len("cookie") + joined
	}

	for field in r.trailers {
		bytes += len(field.name) + len(field.value)
	}

	// Every byte and field is written below before it is read.
	storage, storage_failed := make([]u8, bytes, allocator)
	headers, headers_failed := make([]http.Header, count, allocator)
	trailers, trailers_failed := make([]http.Header, len(r.trailers), allocator)

	if storage_failed != nil || headers_failed != nil || trailers_failed != nil {
		h3_record_arena_free(rec)
		return nil
	}

	at := 0
	clone :: proc(storage: []u8, at: ^int, value: string) -> string {
		start := at^
		at^ += copy(storage[start:], value)
		return string(storage[start:at^])
	}

	l._generation += 1
	rec.listener = l
	rec.generation = l._generation
	rec.connection = r.connection

	if !h3_handler_started(l, rec) {
		h3_record_arena_free(rec)
		return nil
	}

	rec.capsule = r
	rec.connect = r.connect
	rec.storage, rec.headers, rec.trailers = storage, headers, trailers
	rec.request = {
		id             = { rec, rec.generation },
		method         = clone(storage, &at, r.method),
		path           = clone(storage, &at, r.target),
		authority      = clone(storage, &at, r.authority),
		scheme         = clone(storage, &at, r.scheme),
		protocol       = clone(storage, &at, r.protocol),
		content_length = -1,
		peer           = r.peer,
		peer_identity  = r.peer_identity,
		early          = r.early,
		// request_allocator's memory outlives the request: the listener's
		// allocator, not the record's arena.
		allocator      = l._config.allocator,
	}

	index := 0
	cookie := false

	for field in r.headers {
		if field.name == "cookie" {
			if !cookie && cookies > 0 {
				cookie = true
				headers[index] = {
					clone(storage, &at, field.name),
					request_cookies_join(storage, &at, r.headers),
				}

				index += 1
			}

			continue
		}

		headers[index] = { clone(storage, &at, field.name), clone(storage, &at, field.value) }
		index += 1
		if field.name == "content-length" {
			if value, ok := strconv.parse_i64_of_base(field.value, 10); ok && value >= 0 {
				rec.request.content_length = value
			}
		}
	}

	for field, i in r.trailers {
		trailers[i] = { clone(storage, &at, field.name), clone(storage, &at, field.value) }
	}

	rec.request.headers = headers
	if len(trailers) > 0 {
		rec.request.trailers = trailers
	}

	if _, listed := append(&l._records, rec); listed != nil {
		h3_handler_finished(l, rec)
		h3_record_arena_free(rec)
		return nil
	}

	return rec
}

// A zeroed record at the start of an arena of its own over the listener's
// record blocks; nil when none is left.
h3_record_new :: proc(l: ^H3_Server) -> ^H3_Record {
	pool := h3_record_pool(l)

	if pool == nil {
		return nil
	}

	arena: budget.Arena

	if budget.arena_init(&arena, pool, {}, H3_RECORD_ARENA_BYTES) != .None {
		return nil
	}

	rec, failed := new(H3_Record, budget.arena_allocator(&arena))

	if failed != nil {
		budget.arena_destroy(&arena)
		return nil
	}

	// The arena moves into the record it holds; its allocator is taken from
	// there on.
	rec._arena = arena
	return rec
}

// Gives back the record's arena, the record with it, wiped first: the
// copies of a request's head (its Authorization, its Cookie) and of its
// answer go back to request.block holding none of their octets, as a
// capsule request block does. Wiped is what the allocations may have
// written: each block before the current whole, the current up to its
// offset, each made addressable first (the arena poisons what no allocation
// holds); the blocks' headers stay. Nothing of the record may be read after.
h3_record_arena_free :: proc(rec: ^H3_Record) {
	arena := rec._arena

	for block := arena.first; block != nil; block = block.next {
		end := block.bytes if block != arena.current else arena.offset
		assert(end >= budget.ARENA_BLOCK_HEADER)
		assert(end <= block.bytes)
		data := (cast([^]u8)block)[budget.ARENA_BLOCK_HEADER:end]
		sanitizer.address_unpoison(data)
		mem.zero_explicit(raw_data(data), len(data))
		if block == arena.current do break
	}

	budget.arena_destroy(&arena)
}

// Marks a record closed: the capsule no longer holds its request.
h3_record_closed :: proc(rec: ^H3_Record, reset: bool) {
	if !rec.request.closed {
		rec.request.closed = true
		rec.request.reset = reset
	}

	rec.capsule = nil
	rec.connect = nil
	rec.exchange = nil
	rec.dirty = true
}

h3_record_free :: proc(l: ^H3_Server, rec: ^H3_Record) {
	// A record freed while its handler runs is no longer found without a
	// scan, nor is any record an outer run would restore (h3_record_run).
	if l._handling == rec {
		l._handling = nil
	}

	l._frees += 1

	for entry, i in l._records {
		if entry == rec {
			ordered_remove(&l._records, i)
			break
		}
	}

	// A request of its connection may be waiting for this handler's place
	// (h3_on_request): the capsule offers it again at the next step.
	h3_handler_finished(l, rec)
	h3_record_mark(rec)
	if rec.deferred_begun {
		deferred_destroy(&rec.deferred)
	}

	h3_record_arena_free(rec)
}

// Builds the record's response fields from headers: names lowercased, the
// fields HTTP/3 forbids and content-length dropped, then content-length from
// content_length when with_length and the response may carry one. Names and
// values are copied into the record, so the fields borrow nothing from the
// caller or the exchange: a handler may cancel or free what it passed as soon
// as the call returns. An invalid name or value is .Invalid_Config; more
// fields than a response holds, names and values longer than
// http.MAX_HEADER_SIZE, or a section whose block could pass
// http3.RESPONSE_BLOCK_BYTES (h3_response_block_bound), .Capacity. On an
// error the record is unchanged.
h3_record_fields :: proc(
	rec: ^H3_Record,
	headers: []http.Header,
	content_length: i64,
	status: int,
	method: string,
	with_length: bool,
) -> Error {
	allocator := budget.arena_allocator(&rec._arena)
	// An exchange's head is bounded by its max_header_bytes (at most
	// http.MAX_HEADER_SIZE); a tunnel's headers by this check.
	bytes := 0

	for header in headers {
		bytes += len(header.name) + len(header.value)
		if bytes > http.MAX_HEADER_SIZE {
			return .Capacity
		}
	}

	bytes += 20
	// A field for each header and content-length, at most what a response
	// holds: h3_response_fields refuses past it as before.
	capacity := min(len(headers) + 1, H3_RESPONSE_FIELDS)
	fields, fields_failed := make([]http3.Field, capacity, allocator)
	names, names_failed := make([]u8, bytes, allocator)

	if fields_failed != nil || names_failed != nil {
		delete(fields, allocator)
		delete(names, allocator)
		cause := fields_failed if fields_failed != nil else names_failed

		return cause
	}

	count, ok := h3_response_fields(
		fields,
		names,
		headers,
		content_length,
		status,
		method,
		with_length,
	)

	if !ok {
		delete(fields, allocator)
		delete(names, allocator)
		// More fields than a response holds is a bound reached; otherwise a
		// name or value is not valid HTTP.
		if len(headers) + 2 >= H3_RESPONSE_FIELDS {
			return .Capacity
		}

		return General_Error.Invalid_Config
	}

	if h3_response_block_bound(fields[:count]) > http3.RESPONSE_BLOCK_BYTES {
		delete(fields, allocator)
		delete(names, allocator)
		return .Capacity
	}

	delete(rec.fields, allocator)
	delete(rec.names, allocator)
	rec.fields = fields[:count]
	rec.names = names

	return {}
}

// The most octets the capsule's QPACK block for a response with fields can
// take, with the :status and date it adds. The encoder never uses Huffman
// here (Encoder.use_huffman stays false), so a string is its length and a
// prefixed integer of at most 16384 (a name or value) is 3 octets. A table
// reference takes at most 4 octets (MAX_TABLE_CAPACITY / 32 entries, a 3-bit
// prefix), no more than a literal name of 1 octet, and a reference to a
// whole field no more than that. A field is then at most len(name) + len(value) + 6, and the
// section prefix (required insert count and base, each at most 4 octets)
// 8 more (rep_size, prefix_size in src/http/v3/qpack.odin).
h3_response_block_bound :: proc(fields: []http3.Field) -> int {
	H3_FIELD_OVERHEAD :: 6
	bound :=
		8 +
		len(":status") +
		3 +
		H3_FIELD_OVERHEAD +
		len("date") +
		http.DATE_LENGTH +
		H3_FIELD_OVERHEAD

	for field in fields {
		bound += len(field.name) + len(field.value) + H3_FIELD_OVERHEAD
	}

	return bound
}

// The field section of a response into fields, each lowercased name and its
// value (without the SP and HTAB at either end) copied into names (which holds every header name
// and value and 20 octets more), so no field points into headers. False for an invalid name or
// value, or more fields than fields holds.
h3_response_fields :: proc(
	fields: []http3.Field,
	names: []u8,
	headers: []http.Header,
	content_length: i64,
	status: int,
	method: string,
	with_length: bool,
) -> (
	int,
	bool,
) {
	count, used := 0, 0

	for header in headers {
		if len(header.name) + len(header.value) > len(names) - used {
			return 0, false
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

		// A padded value would be malformed (RFC 9114 section 4.2); the SP and
		// HTAB at either end are not part of it (RFC 9110 section 5.5).
		value := http.header_value_trim(header.value)

		if !http.header_name_valid(lower) { return 0, false }
		if !http.header_value_valid(value) { return 0, false }
		if count == len(fields) { return 0, false }

		value_at := used
		used += copy(names[used:], value)
		fields[count] = { lower, string(names[value_at:used]), false }
		count += 1
	}

	if with_length &&
	   content_length >= 0 &&
	   status >= 200 &&
	   status != 204 &&
	   status != 304 &&
	   (http.response_body_allowed(status, method) || method == "HEAD") {
		if count == len(fields) || len(names) - used < 20 {
			return 0, false
		}

		text := strconv.write_int(names[used:], content_length, 10)
		used += len(text)
		fields[count] = { "content-length", text, false }
		count += 1
	}

	return count, true
}

// Calls the record's handler, up to H3_HANDLER_YIELDS times while it yields.
h3_record_run :: proc(l: ^H3_Server, rec: ^H3_Record) {
	for call in 0 ..< H3_HANDLER_YIELDS {
		// A handler that runs another record's handler (a nested
		// h3_record_run) finds its own record again when that one returns,
		// unless a record was freed meanwhile (the outer one may be it): it
		// is then found by the scan.
		outer, frees := l._handling, l._frees
		l._handling = rec
		result := l._handler(l, &rec.request, l._user)
		l._handling = outer if l._frees == frees else nil

		if result == .Done {
			rec.handler_done = true
			// Its place frees for a request of its connection waiting for
			// one (h3_on_request).
			h3_handler_finished(l, rec)
			h3_record_mark(rec)
			if !rec.request.closed {
				// Abandoned: the capsule resets the stream at its next look.
				rec.abandoned = true
			}

			return
		}

		if result == .Waiting {
			return
		}

		if call == H3_HANDLER_YIELDS - 1 {
			rec.dirty = true
			l._again = true
		}
	}
}

// Marks the record's connection for the capsule's next service, and asks
// for that step before the listener waits: the facade changed something of
// the request that only that service sees (http3.Live_Config.marks_changes).
// Every change to a request outside the capsule's own look at it (its
// h3_on_request, h3_stream_next and h3_duplex_resume calls) comes here.
h3_record_mark :: proc(rec: ^H3_Record) {
	rec.listener._again = true
	http3.listener_mark(&rec.listener._live, rec.connection)
}

// Runs the handlers of records that changed and frees the records whose
// handler finished. True when any handler ran.
h3_run_changed :: proc(l: ^H3_Server) -> bool {
	ran := false

	for i := 0; i < len(l._records); {
		rec := l._records[i]

		if rec.deferred_begun && deferred_poll(&rec.deferred) {
			rec.dirty = true
		}

		if rec.dirty && !rec.handler_done {
			rec.dirty = false
			ran = true
			h3_record_run(l, rec)
			if rec.tunnel && rec.connect != nil {
				// As after an attached step: compare with what it left.
				rec.readiness = h3_record_readiness(rec, rec.connect)
			}

			// Whatever the handler did (an answer, a chunk submitted) the
			// capsule sees at its next look at the request.
			h3_record_mark(rec)
		}

		// The exchange went on without this record's handler (another
		// handler fed or ended it) after its stream found nothing to send.
		if rec.drained && h3_exchange_moved(rec) {
			rec.drained = false
			h3_record_mark(rec)
		}

		if rec.handler_done && rec.request.closed {
			h3_record_free(l, rec)
			continue
		}

		i += 1
	}

	return ran
}

// Whether the record's exchange has what h3_stream_next would hand the
// capsule: a body chunk, its end, or its cancellation or failure.
h3_exchange_moved :: proc(rec: ^H3_Record) -> bool {
	x := rec.exchange

	if x == nil {
		return false
	}

	if x.state != .Producing {
		return true
	}

	_, have := exchange_body(x)

	return have
}

// Handlers started on connection and not finished: the records of its
// requests, closed or not, whose handler has not returned .Done. A counter
// per connection, so a waiting request costs no scan of the records.
h3_connection_handlers :: proc(l: ^H3_Server, connection: u64) -> int {
	return l._handlers[connection] if l._handlers != nil else 0
}

// h3_connection_handlers by a scan of the records: what the counter must
// equal (tests).
h3_connection_handlers_scan :: proc(l: ^H3_Server, connection: u64) -> int {
	count := 0

	for rec in l._records {
		if rec.connection == connection && !rec.handler_done {
			count += 1
		}
	}

	return count
}

// A record's handler started: it counts for its connection. False when the
// count could not be kept (the allocator refused the map's room): the
// record must not open, or the handler cap would stop counting under memory
// pressure and a client resetting its requests (Rapid Reset) could start
// handlers past it.
h3_handler_started :: proc(l: ^H3_Server, rec: ^H3_Record) -> bool {
	if rec.connection == 0 || rec.counted {
		return true
	}

	// The map takes its room at its first entry, which reports a refusal.
	if l._handlers == nil {
		l._handlers = make(map[u64]int, l._config.allocator)
	}

	_, count, _, entered := map_entry(&l._handlers, rec.connection)

	if entered != nil {
		return false
	}

	count^ += 1
	l._started += 1
	rec.counted = true

	return true
}

// A record's handler finished, or the record goes: it counts no more. Every
// path that sets handler_done or frees a record passes here.
h3_handler_finished :: proc(l: ^H3_Server, rec: ^H3_Record) {
	if !rec.counted {
		return
	}

	rec.counted = false
	l._started -= 1
	assert(l._started >= 0)
	left := l._handlers[rec.connection] - 1

	if left > 0 {
		l._handlers[rec.connection] = left
	} else {
		delete_key(&l._handlers, rec.connection)
	}
}

// The capsule's request handler: opens the record, runs the handler and hands
// the capsule its answer once there is one. A request whose connection has
// max_request_streams handlers started and not finished waits without a
// record: a client that resets its requests cannot start handlers past its
// stream limit while theirs still run (Rapid Reset). The capsule offers it
// again at every step until a place frees, or its deadline passes.
h3_on_request :: proc(
	user: rawptr,
	r: ^http3.Server_Request,
	response: ^http3.Server_Response,
) -> http3.Response_Status {
	l := cast(^H3_Server)user
	rec := cast(^H3_Record)r.user_data

	if rec == nil {
		if r.connection != 0 &&
		   h3_connection_handlers(l, r.connection) >= h3_request_streams(l._config) {
			return .Pending
		}

		// The listener holds all the handlers it may: the request is refused
		// with 503 (RFC 9110 section 15.6.4), and no record is opened.
		if l._started >= h3_handlers_max(l._config) {
			response^ = { status = 503 }
			return .Ready
		}

		// No record block left (plan 148, 4.4): refused the same way.
		rec = h3_record_open(l, r)
		if rec == nil {
			response^ = { status = 503 }
			return .Ready
		}

		r.user_data = rec
	}

	if !rec.answered && !rec.handler_done {
		rec.dirty = false
		h3_record_run(l, rec)
	}

	if rec.abandoned {
		return .Failed
	}

	if !rec.answered {
		return .Pending
	}

	if !rec.tunnel {
		// The handler may cancel or fail its exchange after answering, before
		// the capsule takes the answer: the stream is reset without a HEADERS
		// frame, as HTTP/2 does, rather than sending a head for a response
		// that will not come.
		x := rec.exchange

		if x == nil || (x.state != .Producing && x.state != .Finishing) {
			return .Failed
		}
	}

	rec.ready = true
	r.response_min_rate = rec.rate_override
	response.status = rec.status
	response.headers = rec.fields
	if rec.tunnel {
		response.duplex = {
			data   = rec,
			resume = h3_duplex_resume,
			drop   = h3_duplex_drop,
		}

	} else {
		response.stream = {
			data = rec,
			next = h3_stream_next,
			drop = h3_stream_drop,
		}
	}

	return .Ready
}

// The capsule released the request: the handler runs once more with closed.
h3_on_release :: proc(user: rawptr, r: ^http3.Server_Request) {
	l := cast(^H3_Server)user
	rec := cast(^H3_Record)r.user_data
	r.user_data = nil
	if rec == nil {
		return
	}

	h3_record_closed(rec, !r.completed)
	if !r.completed {
		rec.reason = h3_release_error(l, r)
	}

	l._again = true
}

// The capsule's early-data policy: the host's, over a view of the request on
// this frame with strings borrowed from the capsule. It allocates nothing and
// opens no record: records are created only in h3_on_request, whose request
// the capsule always releases (h3_on_release), so a request the policy holds
// back or that the connection drops before its handler runs leaves nothing.
h3_on_early :: proc(data: rawptr, r: ^http3.Server_Request) -> bool {
	l := cast(^H3_Server)data

	if l._config.early == nil {
		return false
	}

	view := H3_Request {
		method         = r.method,
		path           = r.target,
		authority      = r.authority,
		scheme         = r.scheme,
		protocol       = r.protocol,
		content_length = -1,
		peer           = r.peer,
		early          = true,
		allocator      = l._config.allocator,
	}

	return l._config.early(&view, l._config.early_user)
}

// The response body: the exchange's chunks, then Done once it is Finishing
// and drained.
h3_stream_next :: proc(data: rawptr, dst: []u8) -> (int, http3.Stream_Status) {
	rec := cast(^H3_Record)data

	if rec.abandoned {
		return 0, .Failed
	}

	x := rec.exchange

	if x == nil {
		return 0, .Failed
	}

	#partial switch x.state {
	case .Producing, .Finishing:
	case:
		return 0, .Failed
	}

	for {
		body, have := exchange_body(x)

		if !have {
			break
		}

		if len(body) > rec.offset {
			n := copy(dst, body[rec.offset:])
			rec.offset += n
			if rec.offset == len(body) {
				rec.offset = 0
				_ = exchange_release_body(x)
				// Room in the exchange: the handler may submit more.
				rec.dirty = true
			}

			rec.drained = false
			h3_record_mark(rec)
			return n, .Chunk
		}

		// An empty chunk carries nothing.
		rec.offset = 0
		_ = exchange_release_body(x)
		rec.dirty = true
	}

	if x.state == .Finishing {
		_ = exchange_complete(x)
		rec.exchange = nil
		rec.dirty = true
		rec.drained = false
		return 0, .Done
	}

	rec.drained = true

	return 0, .Pending
}

h3_stream_drop :: proc(data: rawptr) {
	rec := cast(^H3_Record)data
	rec.exchange = nil
}

// The tunnel's stream callback, run by the capsule on the listener task: the
// attached step, or the handler, when the tunnel's readiness changed.
h3_duplex_resume :: proc(data: rawptr, endpoint: ^http3.Connect_Stream) -> http3.Duplex_Status {
	rec := cast(^H3_Record)data

	if rec.abandoned {
		return .Failed
	}

	if rec.capsule != nil {
		rec.connect = endpoint
	}

	readiness := h3_record_readiness(rec, endpoint)
	remote_fin := readiness.remote_fin
	changed := readiness != rec.readiness
	rec.readiness = readiness

	if rec.step != nil && !rec.step_done {
		if changed || rec.step_again {
			rec.step_again = false
			for call in 0 ..< H3_HANDLER_YIELDS {
				result := rec.step(&rec.view, rec.step_user)

				if result == .Done {
					rec.step_done = true
					rec.finished = true
					return .Done
				}

				if result == .Waiting {
					break
				}

				if call == H3_HANDLER_YIELDS - 1 {
					rec.step_again = true
					h3_record_mark(rec)
				}
			}

			// What the step left is the readiness to compare with: a queue it
			// emptied and the next step refilled to the same count is a change.
			rec.readiness = h3_record_readiness(rec, endpoint)
		}

	} else if changed {
		rec.dirty = true
	}

	// Done ends the capsule's reading, so it waits for the peer's end.
	if rec.finished && remote_fin && endpoint.input_n == 0 {
		return .Done
	}

	return .Pending
}

// A tunnel's readiness as its stream callback compares it.
h3_record_readiness :: proc(rec: ^H3_Record, endpoint: ^http3.Connect_Stream) -> H3_Readiness {
	readable, writable, remote_fin, cancelled := http3.connect_stream_status(endpoint)

	return {
		readable = readable,
		writable = writable,
		remote_fin = remote_fin,
		cancelled = cancelled,
		closed = rec.request.closed,
	}
}

h3_duplex_drop :: proc(data: rawptr) {
}
