package async

// One HTTP server over HTTP/1.1, HTTP/2 and HTTP/3: a TCP accept loop that
// runs each connection on its own task and dispatches it by ALPN to the
// HTTP/1.1 or the HTTP/2 facade, and an optional HTTP/3 listener on the accept
// task, all behind one handler that sees one request type.
//
// It follows Saba's server runtime: the accept task with its listen and bound
// endpoint, the batched accept loop and its error policy, the HTTP/3 listener
// beside it and the ALPN dispatch after the TLS handshake. Routing, admission, observability and
// response content coding stay Saba's.
//
// Lifetime:
//
// - The accept task calls server_begin from its first resume, then
//   server_resume from every resume and returns its result. Its on_cancel
//   returns server_cancel(s); its on_done calls server_destroy(s). Never copy
//   or move a Server after server_begin.
// - Each TCP connection gets a task of its own, allocated from
//   Server_Config.allocator: the runtime's task capacity must cover
//   max_connections and the accept task.
// - The handler runs on the task that owns the request: the connection's task
//   for HTTP/1.1 and HTTP/2, the accept task for HTTP/3. Work done elsewhere
//   hands its result back through request_defer.
// - server_shutdown (any thread) stops accepting, lets the open requests
//   finish until its deadline, cancels what is left then, and server_resume
//   returns .Done once every connection and the HTTP/3 listener finished.

import "core:mem"
import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:time"
import "budget"
import http_api "http"
import owned_api "owned"
import rt "runtime"
import tls_api "tls"

// The Date field cache of the worker thread that runs a server's connections.
@(thread_local)
server_date_cache: HTTP_Date_Cache

// Writes the current Date field (http.DATE_LENGTH bytes) into dst and returns
// it: a server_date_clock read, and a format once a second per thread.
server_date :: proc(dst: []u8) -> string {
	return http_api.date_cached(dst, &server_date_cache, server_date_clock())
}

// The wall clock of the Date field. On Linux CLOCK_REALTIME_COARSE through the
// vDSO: the time of the last timer tick, behind by a few milliseconds at most,
// read without the hardware counter, which a field of one-second resolution
// does not need. CLOCK_REALTIME elsewhere.
server_date_clock :: proc "contextless" () -> time.Time {
	t: posix.timespec
	posix.clock_gettime(SERVER_DATE_CLOCK, &t)

	return { _nsec = i64(t.tv_sec) * 1e9 + i64(t.tv_nsec) }
}

when ODIN_OS == .Linux {
	// CLOCK_REALTIME_COARSE.
	SERVER_DATE_CLOCK :: posix.Clock(5)
} else {
	SERVER_DATE_CLOCK :: posix.Clock.REALTIME
}

// The protocols the server and the client speak.
Protocol :: enum {
	HTTP1,
	HTTP2,
	HTTP3,
}

// The listen(2) backlog when Server_Config.backlog is zero.
SERVER_DEFAULT_BACKLOG :: 128

// Concurrent TLS handshakes when Server_Config.max_handshakes is zero.
SERVER_DEFAULT_HANDSHAKES :: 128

// Server_Config.max_handshakes that turns the handshake cap off.
SERVER_HANDSHAKES_OFF :: -1

// Server_Config.max_encoders that turns the handlers' encoder cap off.
SERVER_ENCODERS_OFF :: -1

// How long a TCP handshake must have waited on its client, without a
// complete TLS record from it, before a newcomer at a full cap takes the
// slot.
SERVER_HANDSHAKE_EVICT_QUIET :: time.Second

// TLS record units (plan 148, 4.4) while connections wait for one: a
// connection that has held its unit parked on its peer for
// SERVER_RECORD_EVICT_QUIET in all, and moved less than record_min_rate in
// that time, is cut so its unit goes to them, the least progress first, at
// most SERVER_RECORD_EVICT_BATCH at a time, every SERVER_RECORD_TEND while
// any connection waits.
SERVER_RECORD_EVICT_QUIET :: time.Second

// Server_Config.record_min_rate's default: the HTTP/1.1 and HTTP/2 transfer
// floors' (H1_DEFAULT_MIN_TRANSFER_RATE, H2_DEFAULT_BODY_MIN_RATE).
SERVER_DEFAULT_RECORD_MIN_RATE :: 500
SERVER_RECORD_EVICT_BATCH :: 16
SERVER_RECORD_TEND :: 50 * time.Millisecond

// Server_Config.record_wait_timeout's default.
SERVER_DEFAULT_RECORD_WAIT_TIMEOUT :: 10 * time.Second

// Server_Config.record_wait_shed's default: twice as many queued waiters as
// the record pool holds units.
SERVER_RECORD_WAIT_SHED :: 2

// Settings of a Server. Zero values select the defaults named.
Server_Config :: struct {
	// The TCP endpoint to listen on; port 0 picks one (server_port). Its
	// address is also the HTTP/3 listener's.
	endpoint:          net.Endpoint,
	// The listen(2) backlog. Zero is SERVER_DEFAULT_BACKLOG.
	backlog:           int,
	// TLS for the TCP connections. Nil serves cleartext. The server sets alpn
	// from protocols ({ ALPN_H2, ALPN_HTTP1 }, in that order) and require_alpn
	// when HTTP/1.1 is not offered, so both must be left zero
	// (.Invalid_Config otherwise); every other field is used as given.
	tls:               Maybe(Accept_TLS_Config),
	// What the server speaks. Empty is { .HTTP1, .HTTP2 }. Cleartext HTTP/2 (prior
	// knowledge) is served only when protocols is exactly { .HTTP2 }; otherwise a
	// cleartext connection is HTTP/1.1. .HTTP3 needs tls.
	protocols:         bit_set[Protocol],
	// The HTTP/3 listener's UDP port; zero picks one (server_quic_port).
	quic_port:         int,
	// TCP connections served at once, each a slot reserved at server_begin
	// (server.connection): with every slot held the server stops accepting,
	// and newcomers wait in the listen queue until a connection retires.
	// Zero is the runtime's task capacity, or fewer when memory_limit's
	// connection share holds fewer; an explicit count the share cannot hold
	// is .Invalid_Config.
	max_connections:   int,
	// TCP connections served at once from one peer address, the whole IPv4
	// or IPv6 address as the HTTP/3 listener's max_connections_per_address
	// counts it (no IPv6 prefix grouping); one more is closed as soon as it is
	// accepted, as is one whose address cannot be read. The count is the TCP
	// connections' own: the HTTP/3 listener counts its connections apart.
	// Zero is no per-address limit: a server behind a proxy or a load
	// balancer sees one address for every client. max_connections still
	// bounds them all.
	max_connections_per_address: int,
	// TLS handshakes in progress. At the cap the server stops accepting TCP
	// connections, which wait in the listen queue (backlog) until a slot is
	// given back, and a new HTTP/3 Initial is refused, unless a TCP
	// handshake has waited on its client for SERVER_HANDSHAKE_EVICT_QUIET,
	// counted from the first time it found no complete TLS record to read,
	// and is still waiting: that connection is closed and the newcomer takes
	// its slot. Time a connection spends queued behind busy workers is never
	// counted against its client. A client that sent a complete TLS record and
	// then stalls is never evicted: it holds its slot, and with the cap full
	// it holds the accept, until tls.handshake_timeout
	// (ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT, 10 s from when the server starts the
	// connection, after any wait in the listen queue or parked) ends it. Lowering
	// handshake_timeout bounds that. Zero is SERVER_DEFAULT_HANDSHAKES.
	// SERVER_HANDSHAKES_OFF turns the cap off; any other negative value is
	// .Invalid_Config. Cleartext is not counted: it has no handshake. An
	// established connection does not hold a slot. HTTP/3's own table still
	// bounds it.
	max_handshakes:      int,
	// Heavy codecs the handlers run at once (Coding_Limit): encoders and
	// Brotli decoders, counted through the limit request_coding_limit gives
	// them. A codec a handler creates with a nil limit counts against it too
	// (coding_server_limit). Past it coding_encode_smaller,
	// body_encoder_init and body_decoder_init return .Capacity: send the body
	// unencoded, or refuse a coded request body. Each counted codec takes at
	// most CODING_MAX_CALL_BYTES, so the default, CODING_DEFAULT_MAX_ENCODERS,
	// holds at most 16 x 16 MiB = 256 MiB. Destroy every codec before the
	// server. SERVER_ENCODERS_OFF turns the cap off; any other negative value
	// is .Invalid_Config.
	max_encoders:        int,
	// How long a TLS connection may wait for a unit of the record pool
	// (plan 148, 4.4) in one wait: past it the connection is cut, so the
	// exhaustion of the record pool does not spread into the request
	// blocks, buffers and connection slots its waiters hold. Nothing is sent
	// first: a 503 or a GOAWAY needs the records the connection waits for.
	// The wait is the server's, never charged to the peer's timeouts. Zero
	// is SERVER_DEFAULT_RECORD_WAIT_TIMEOUT; negative is .Invalid_Config.
	record_wait_timeout: time.Duration,
	// The octets a second a TLS connection must move, in record octets
	// both ways (a record still arriving counted as it comes), while it
	// holds a unit of records waiting on its peer: when others wait for a
	// unit, only a holder below the floor is cut to free one
	// (server_records_tend), the least progress first, so a slow but steady
	// transfer keeps its unit and a peer that dribbles loses it. The floor
	// rises with contention: this rate times one plus the queued waiters per
	// unit, the queue counted up to record_wait_shed times the units, so at
	// most three times this rate at the default shed line. A transfer above
	// that is never cut. The residual cost: peers that each move just above
	// the floor, about 1.5 KB/s at the defaults, hold every unit, one peer a
	// unit, as long as they keep it up. Zero is
	// SERVER_DEFAULT_RECORD_MIN_RATE; negative is .Invalid_Config.
	record_min_rate:     int,
	// How many connections may queue for a unit of TLS records, as a multiple
	// of the units the record pool holds. Waiters queue in two classes
	// (plan 148, 4.4): established connections, which completed a request or
	// are in the middle of one, ahead of new ones, FIFO within each. Past
	// this many, the newest waiter of the lowest class is closed (it holds no
	// unit, so that costs nothing), counted as Server_Memory.record_wait_sheds:
	// a new connection arriving is refused, and an established one arriving
	// queues and closes the newest queued new connection; an established
	// waiter is shed only when no new one is left. Zero is
	// SERVER_RECORD_WAIT_SHED; negative is .Invalid_Config.
	record_wait_shed:    int,
	// Bytes the server may hold (plan 148). server_begin carves the pools of
	// its plan from it (server_memory_plan), reserving and prefaulting them
	// at once: a machine without the memory refuses the server at startup.
	// .Invalid_Config when the limit cannot hold the least plan (the
	// shortfall is server_memory_plan's), or when an explicit limit passes
	// what the machine allows (budget.machine_memory_bytes). The count the lines
	// below judge is the gauge (the prefaulted pools, TLS, Stream staging, an
	// unmanaged HTTP/2 connection, HTTP/3) plus the root scope's used bytes
	// when scope is managed; a managed connection's buffers are in that
	// scope and are not counted again. Zero is three quarters of the least
	// of the machine's bounds: its cgroup's memory.max and memory.high, its
	// RLIMIT_AS and RLIMIT_DATA, its physical memory (or the build's
	// ASYNC_MEMORY_LIMIT, server_memory_limit_default). Negative is
	// .Invalid_Config. At 95% idle TCP connections are shed. At 98% a new TCP
	// socket is closed and a new HTTP/3 Initial is refused. A request in
	// progress is left to finish, and so is a handshake already under way.
	// Each server plans its own: a process that begins several sets each
	// one's. Other platforms than Linux and Darwin have no probe of their
	// memory, so a zero limit there is usually .Invalid_Config: set it.
	memory_limit:        i64,
	// The most bytes one request's arena holds (plan 148, 4.5): HTTP/1.1's
	// head table and path. A head past it is answered 503 and its connection
	// closed. Also the size of the request.large slots, one per arena block
	// larger than REQUEST_BLOCK_BYTES. Rounded up to whole
	// REQUEST_BLOCK_BYTES; zero is SERVER_DEFAULT_REQUEST_BYTES (64 KiB);
	// negative, or past H1_MAX_REQUEST_BYTES (1 GiB), is .Invalid_Config.
	// It sets http1.request_bytes, which must be left zero. With .HTTP3 it
	// also bounds an HTTP/3 request's record (H3_Record): its copy of the
	// head and trailers and its answer's fields, whose largest allocation
	// takes a request.large slot; a request_bytes below what the HTTP/3
	// field limits need (h3_record_request_bytes) is .Invalid_Config.
	request_bytes:       int,
	// How long a connection, of any protocol, takes new requests, as Envoy's
	// max_connection_duration: past it HTTP/1.1 answers with Connection:
	// close and closes once the response was written (an idle connection at
	// once), HTTP/2 and HTTP/3 send GOAWAY and close once their open requests
	// finished. It spreads long-lived clients over a pool of servers again.
	// The derived default of http1, http2 and http3.max_connection_duration
	// (a zero one is this). Zero is off; negative is .Invalid_Config.
	max_connection_duration: time.Duration,
	// The server's budget scope, the parent of every TCP connection's, and the
	// limits of the child each connection opens under it (zero limits: the
	// connection charges scope; docs/configs.md section 2). The HTTP/3
	// listener takes no scope. Zero is unmanaged.
	scope:             Budget_Scope,
	connection_limits: Budget_Limits,
	// The per-protocol settings, used as given except for what the server
	// sets itself, which must be left zero (.Invalid_Config otherwise):
	// http1.scope, http1.connection_limits, http2.scope and
	// http2.connection_limits come from scope and connection_limits, and
	// http3.endpoint from endpoint.address and quic_port. Derived defaults: a
	// zero http1.allocator, http2.allocator or http3.allocator is allocator,
	// http3.certificates and http3.get_certificate, both nil, are tls's
	// (with tls.get_certificate_user), a nil http3.client_auth is
	// tls.client_auth, a nil http3.tickets is tls.tickets (resumption;
	// HTTP/3 early data also needs http3.early, and TCP ignores
	// tickets.early_data), and a zero
	// http1.max_connection_duration, http2.max_connection_duration or
	// http3.max_connection_duration is max_connection_duration.
	http1:             H1_Server_Config,
	http2:             H2_Server_Config,
	http3:             H3_Server_Config,
	// Accept websockets (ws_accept) over HTTP/2 and HTTP/3 too:
	// sets http2.enable_connect_protocol and http3.enable_connect_protocol
	// (each stays set when the caller set it), so the server advertises
	// extended CONNECT (RFC 8441, RFC 9220). HTTP/1.1 upgrades need nothing.
	// An extended CONNECT for another protocol (request_upgrade says which)
	// reaches the handler too, which answers 501 when it does not support it.
	// A plain CONNECT (no :protocol: a TCP tunnel, which no handler can open)
	// is answered 501 by the server itself on every protocol.
	websocket:         bool,
	// The most a websocket session of this server holds (its sizes:
	// max_frame_bytes, max_message_bytes, max_output_bytes,
	// max_output_messages; zero fields the WS_DEFAULT_* ones). Each session
	// the server plans is one slot of ws_session_slot_bytes(websocket_limits)
	// reserved at startup (plan 148); a ws_accept whose config needs more is
	// .Invalid_Config, one that finds every slot taken .Capacity.
	websocket_limits:  WS_Session_Config,
	// Never send 100 (Continue) to a request that carries expect:
	// 100-continue, over any protocol: sets http1.no_continue,
	// http2.no_continue and http3.no_continue (each stays set when the
	// caller set it). The zero value sends it as each protocol's no_continue
	// describes.
	no_continue:       bool,
	// Allocates connection records, connection tasks and request records. Zero
	// is context.allocator at server_begin. It must be usable from any worker.
	allocator:         mem.Allocator,
}

// One request as the handler sees it, whatever protocol carried it: read it
// through the request_ procedures, answer it through the response_ ones. The
// same record is the handler's Server_Response. Strings and headers stay valid
// until the handler returns .Done.
Server_Request :: struct {
	// Free for the handler: its per-request state.
	user:      rawptr,
	_via:      union {
		Server_H1,
		Server_H2,
		Server_H3,
	},
	_server:   ^Server,
	// HTTP/2 and HTTP/3: the server.request shard the record came from and
	// goes back to (server_request_give); nil for one from the allocator.
	_pool:     ^budget.Block_Pool,
	// HTTP/1.1 only: the connection, and the end of the request, which the
	// HTTP/1.1 facade does not report itself.
	_owner:    ^Server_Connection,
	_closed:   bool,
	_reset:    bool,
	// HTTP/1.1: why a reset request ended (request_failure).
	_reason:   Error,
	_exchange: ^Exchange_Body,
	// HTTP/1.1: the session ws_accept answered with a 101; the
	// connection binds it once the 101 is out.
	_ws:       ^WS_Session,
	// HTTP/1.1: how that session ended, written by the session before its
	// on_close, which may destroy it.
	_ws_end:   WS_Close,
	// The answer the server owns: a refused websocket request's, or
	// response_bytes'. Destroyed when the request ends.
	_answer:   Exchange_Body,
	_owned:    bool,
	// HTTP/1.1: response_bytes wrote the answer into the connection's
	// response buffer (h1_respond_bytes); it ends when that is written. The
	// connection keeps it, so a handler that returns .Done after it ends the
	// request at once: nothing is left to hold it for.
	_inline:   bool,
	// response_send handed an answer over.
	_answered: bool,
	// The handler returned .Done after an answer the server owns: it is not
	// called again, and the server holds the request until it closes.
	_finished: bool,
	// HTTP/1.1 and HTTP/2: the connection's client certificate, read when
	// the record was made (request_peer_identity).
	_peer:     Peer_Identity,
}

// The answer side of a request: the same record as its Server_Request.
Server_Response :: struct {
	_request: Server_Request,
}

// Called on the task that owns the request when it arrives and again on every
// change of it: body bytes or their end, room in the response, a Deferred's
// completion (request_defer) and its close. Return .Waiting until something
// changes, .Yield to run again now, and .Done only once request_closed: the
// response was sent whole, or the request was reset. An earlier .Done
// abandons the request: HTTP/1.1 answers 500 if nothing was answered and
// closes the connection, HTTP/2 and HTTP/3 reset the stream. The exception is
// an answer the server owns (response_bytes, a websocket refusal): after it,
// .Done ends the handler's part, the answer goes on, and the handler is not
// called again. A request whose head, or trailer section, is past the
// protocol's head bounds is answered 431 by the server on every protocol;
// for trailers that arrive once the response head left, HTTP/2 and HTTP/3
// reset the stream and HTTP/1.1 closes the connection after the response.
// A handler that was already reading the body sees its reads fail with
// .Capacity. One resume of the connection may call the handler several
// times as its Stream makes progress, so context.temp_allocator (freed after
// each resume) may span several calls: keep nothing it gave past a call.
Handler :: #type proc(
	request: ^Server_Request,
	response: ^Server_Response,
	user: rawptr,
) -> Resume_Result

// One server. Never copy or move it after server_begin.
Server :: struct {
	_self:        ^Server,
	_runtime:     ^Runtime,
	_task:        ^Task,
	_config:      Server_Config,
	_handler:     Handler,
	_user:        rawptr,
	_allocator:   mem.Allocator,
	_alpn:        [2]string,
	_alpn_count:  int,
	_tcp:         bool,
	_listener:    Socket,
	_listening:   bool,
	_port:        int,
	_h3:          H3_Server,
	_h3_on:       bool,
	_quic_port:   int,
	// The HTTP/3 listener's stats, taken once it began: they stay readable
	// after the listener ends while the server goes on.
	_h3_stats:    H3_Server_Stats,
	// Wakes the accept task; each connection holds a retained copy, so a
	// connection that retires after the server is gone wakes nothing.
	_signal:      Signal,
	// The connections, their count and the accept policy's state. The list is
	// shared with the connections' on_done: under _mutex.
	_mutex:       sync.Mutex,
	// Reserved at begin for max_connections: appending never grows it.
	_connections: [dynamic]^Server_Connection,
	_max:         int,
	// TLS handshakes reserved at accept and released when the handshake
	// finishes, fails, or the connection retires first. HTTP/3's unfinished
	// handshakes share it. Under _mutex.
	_handshakes:  int,
	// The accept task stopped accepting at the handshake cap
	// (server_handshake_room, server_admit): the next slot given back wakes
	// it. Under _mutex.
	_held:        bool,
	// A socket accepted after server_handshake_room found room that was gone
	// by server_admit (_parked_on): kept, not closed, and admitted before any
	// other once a slot is given back. Accept task only.
	_parked:      net.TCP_Socket,
	_parked_on:   bool,
	// The handlers' encoders (max_encoders), handed out by
	// request_coding_limit.
	_coding:      Coding_Limit,
	// When the server first waited for its coding limit's codecs and leases
	// (server_codecs_step).
	_codecs_since: time.Tick,
	// TLS record units (server_records_tend): the waits for one begun, the
	// connections cut to free one, and those cut at record_wait_timeout.
	// Atomic.
	_record_waits:     int,
	_record_evictions: int,
	_record_wait_cuts: int,
	_record_wait_sheds: int,
	// The tick of the last tend that scanned (server_records_tend): one scan
	// per SERVER_RECORD_TEND at most. Accept task only.
	_tend_last:       time.Tick,
	// Uncharged bytes. Atomic. Connections and the HTTP/3 listener add to it.
	_gauge:       Load_Gauge,
	// The TLS connections' record buffers, counted on _gauge.
	_records:     TLS_Record_Pool,
	// The pools of the server's memory and the region they are carved
	// from (memory.odin), reserved and prefaulted at server_begin.
	_plan:        Server_Memory_Plan,
	_region:      budget.Region,
	// The region's prefaulted bytes that no pool counts (the alignment
	// between pools and the last page's rest), counted on _gauge so it
	// sees every resident byte.
	_padding:     i64,
	// The arena blocks of HTTP/1.1's requests and HTTP/3's records, and
	// HTTP/1.1's grown buffers, fixed pools on _region, counted on _gauge.
	_blocks:      Block_Pools,
	// The HTTP/3 listeners' request blocks, likewise.
	_h3_requests: H3_Request_Pools,
	// The connection records and the request records (memory.odin).
	_records_pools: Server_Record_Pools,
	// The accept task's place in the connection pool's queue while it waits
	// for a connection slot (server_accept_slot): accept is held, the
	// newcomers wait in the listen queue. Accept task only.
	_slot_waiter: budget.Block_Waiter,
	// The HTTP/3 listener's counting allocator. A connection keeps its own.
	_load:        Load_Source,
	// The websocket sessions' counting allocator (ws_accept), over allocator.
	_ws_load:     Load_Source,
	_accepted:    bool,
	_retry:       Deadline,
	// server_shutdown, from any thread: the deadline, then the flag.
	_stop_at:     i64,
	_stop_epoch:  u64,
	_shutdown:    bool,
	// The accept task saw the shutdown, or lost its listener with no HTTP/3:
	// no listener, connections told. Atomic: connections read it
	// (server_stopping).
	_draining:    bool,
	_stop:        Deadline,
	_stragglers:  bool,
	_cancelled:   bool,
	// Why the server stopped serving on its own (server_failure).
	_failure:     Error,
	// Last, so the release zeroes the record before it and leaves the gate
	// closed for a call still on its way in (any_thread_zero).
	_gate:        Any_Thread_Gate,
}

// Why the server stopped serving on its own (docs/errors.md, section 2): the
// listener's fatal accept error, or the HTTP/3 listener's failure
// (h3_server_failure), whichever came first. One connection's failure is
// never the server's. nil while it serves, after a shutdown or cancel too;
// valid until server_destroy. On the server's task, or on no task (on_done).
server_failure :: proc(s: ^Server) -> Error {
	if !server_valid(s) {
		return nil
	}

	return s._failure
}

// A request over each protocol: the facade and its request.
Server_H1 :: struct {
	connection: ^H1_Server,
	request:    ^H1_Request,
}

Server_H2 :: struct {
	server:  ^H2_Server,
	request: ^H2_Request,
}

Server_H3 :: struct {
	listener: ^H3_Server,
	request:  ^H3_Request,
}

// One TCP connection of a Server, on its own task.
Server_Connection :: struct {
	task:     Task,
	server:   ^Server,
	signal:   Signal,
	socket:   Socket,
	stream:   Stream,
	phase:    Server_Connection_Phase,
	h1:       H1_Server,
	// HTTP/2's facade, allocated once the connection chose HTTP/2, so an
	// HTTP/1.1 connection does not carry it; freed after the connection
	// left the server's list, since another thread may shut it down until
	// then.
	h2:       ^H2_Server,
	// The facade serving the connection, then serving: set once it began.
	protocol: Protocol,
	// The peer's address (max_connections_per_address), when it was read.
	peer:     net.Address,
	// This connection holds one of the server's handshake slots. Under the
	// server's _mutex once the connection is in its list.
	handshake: bool,
	// The handshake first waited on its client with no complete TLS record
	// read, and when (server_handshake_victim). Under the server's _mutex.
	waited:       bool,
	waited_since: time.Tick,
	// The TLS server consumed a complete record from the client. Atomic;
	// published by the connection's task.
	hello:     bool,
	// Counts the stream's and, when the scope is unmanaged, the HTTP/2
	// facade's allocations. Points at the server's gauge.
	_load:     Load_Source,
	// The TLS stream's record buffers, from the server's _records.
	_records:  TLS_Record_Source,
	// While the connection holds a unit of records: when its task last
	// parked waiting on its peer (a clock tick in nanoseconds; zero while it
	// runs, waits on something else or holds no unit), how long it was
	// parked so before, in all, and the record octets it moved, since it took
	// the unit (server_records_tend). Atomic; written by its task.
	unit_parked_at:  i64,
	unit_parked_for: i64,
	unit_moved:      i64,
	// The connection's moved octets when it last held no unit: the base of
	// unit_moved. Its task only.
	unit_moved_from: int,
	serving:  bool,
	aborted:  bool,
	closing:  Deadline,
	// HTTP/1.1: the record of the request in progress, whether the handler
	// still holds it, and the Deferred of request_defer.
	request:  Server_Request,
	active:   bool,
	deferred: Deferred,
	deferred_begun: bool,
	// Serve_WS: the shutdown's Close 1001 was queued.
	going_away: bool,
	// Published by the connection's task when a resume returns: the
	// connection is idle (server_connection_idle) until its next resume.
	// server_shed_idle reads only this, from the accept task or the HTTP/3
	// listener's, never the facades' fields, which the connection's task
	// writes and h2_server_destroy frees.
	idle:     bool,
	// The connection completed a request: its waits for a unit of TLS
	// records queue in the established class, ahead of connections that
	// never did (TLS_Record_Source.established). Its task only.
	exchanged: bool,
}

Server_Connection_Phase :: enum u8 {
	Begin,
	Handshake,
	Choose,
	Serve_H1,
	Serve_H2,
	// A websocket session over the Stream an HTTP/1.1 101 handed over.
	Serve_WS,
	Close,
	Abort,
	Quiesce,
	Finished,
}

// Accepts taken in one resume before the task yields (Saba ACCEPT_BATCH_LIMIT
// is 32). A yield queues the accept task behind every connection task its
// batch woke, while the kernel resets connections past a full listen queue
// (128 on macOS, kern.ipc.somaxconn): 64 takes half of one per resume.
SERVER_ACCEPT_BATCH :: 64
// The pause after an accept failed for want of a resource (Saba
// ACCEPT_RETRY_INTERVAL).
SERVER_ACCEPT_RETRY :: 100 * time.Millisecond
// Bounds a connection's graceful TLS close.
SERVER_CLOSE_TIMEOUT :: 5 * time.Second

// What to do after accept failed (Saba accept_error_action).
Server_Accept_Action :: enum {
	// The listener is unusable.
	Fatal,
	// One connection was lost; accept again at once.
	Retry,
	// A resource is exhausted; wait SERVER_ACCEPT_RETRY.
	Backoff,
}

// Starts the server on task, the running task (the HTTP/3 listener binds on
// it): listens on config.endpoint when HTTP/1.1 or HTTP/2 is offered and
// begins the HTTP/3 listener when .HTTP3 is. handler runs for every request with
// user. task's on_cancel must return server_cancel(s) and its on_done call
// server_destroy(s). On error nothing was kept.
server_begin :: proc(
	s: ^Server,
	task: ^Task,
	config: Server_Config,
	handler: Handler,
	user: rawptr,
) -> Error {
	if s == nil || task == nil || task.runtime == nil || handler == nil {
		return General_Error.Invalid_Config
	}

	if s._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	r := task.runtime
	settings, valid := server_config_resolve(r, config)

	if !valid {
		return General_Error.Invalid_Config
	}

	s^ = {
		_runtime   = r,
		_task      = task,
		_config    = settings,
		_handler   = handler,
		_user      = user,
		_allocator = settings.allocator,
		_max       = settings.max_connections,
		_tcp       = settings.protocols & { .HTTP1, .HTTP2 } != {},
		_coding    = { max_encoders = max(settings.max_encoders, 0) },
	}

	workers := rt.worker_count(r)

	if s._config.memory_limit == 0 {
		s._config.memory_limit = server_memory_limit_default()
	} else if !server_memory_limit_allowed(s._config.memory_limit) {
		s^ = {}
		return General_Error.Invalid_Config
	}

	if s._config.memory_limit <= 0 {
		s^ = {}
		return General_Error.Invalid_Config
	}

	if config.max_connections == 0 {
		// No explicit count: as many as the limit's connection share holds,
		// at most the task capacity (plan 148). An explicit one the share
		// cannot hold is refused below.
		needs := server_memory_shape(settings, workers)
		fit := server_memory_connections(s._config.memory_limit, needs)
		settings.max_connections = min(settings.max_connections, fit)
		s._config.max_connections = settings.max_connections
		s._max = settings.max_connections
	}

	s._plan = server_memory_plan(s._config.memory_limit, server_memory_shape(settings, workers))

	if s._plan.shortfall_bytes > 0 {
		s^ = {}
		return General_Error.Invalid_Config
	}

	if error := server_memory_begin(s, workers); error != nil {
		s^ = {}
		return error
	}

	s._ws_load = { gauge = &s._gauge, backing = settings.allocator }
	s._alpn, s._alpn_count = server_alpn(settings.protocols)
	s._connections = make([dynamic]^Server_Connection, 0, s._max, settings.allocator)

	signal_error: Error
	s._signal, signal_error = signal_create(r, task)
	if signal_error != nil {
		delete(s._connections)
		server_memory_end(s)
		s^ = {}
		return signal_error
	}

	s._self = s

	if s._tcp {
		backlog := settings.backlog
		listener, error := listen(r, task, settings.endpoint, backlog)

		if error == nil {
			endpoint, bound := bound_endpoint(listener)

			if bound != nil {
				_ = close(listener)
				error = bound
			} else {
				s._listener, s._listening, s._port = listener, true, endpoint.port
			}
		}

		if error != nil {
			server_release(s)
			return error_from_runtime(error)
		}
	}

	if .HTTP3 in settings.protocols {
		h3 := settings.http3
		h3.endpoint = { settings.endpoint.address, settings.quic_port }
		if h3.certificates == nil && h3.get_certificate == nil {
			h3.certificates = settings.tls.?.certificates
			h3.get_certificate = settings.tls.?.get_certificate
			h3.get_certificate_user = settings.tls.?.get_certificate_user
		}

		if h3.client_auth == nil {
			// A server that asks TCP clients for a certificate asks HTTP/3
			// clients too, unless http3.client_auth says otherwise.
			h3.client_auth = settings.tls.?.client_auth
		}

		if h3.tickets == nil {
			// Resumption only: early data needs http3.early as well.
			h3.tickets = settings.tls.?.tickets
		}

		if h3.allocator.procedure == nil {
			h3.allocator = settings.allocator
		}

		// HTTP/3 has no scope, so every block the listener allocates is uncharged.
		s._load = { gauge = &s._gauge, backing = h3.allocator }
		h3.allocator = load_allocator(&s._load)
		h3.handshake_admit = server_h3_handshake_admit
		h3.handshake_release = server_h3_handshake_release
		h3.handshake_user = s
		h3.request_pools = &s._h3_requests
		h3.record_blocks = &s._blocks
		if h3.listeners == 0 {
			h3.listeners = h3_default_listeners(s._runtime)
		}

		if error := h3_server_begin(&s._h3, task, h3, server_h3_handler, s); error != nil {
			server_release(s)
			return error
		}

		s._h3_on = true
		s._quic_port = h3_server_port(&s._h3)
		s._h3_stats = h3_server_stats(&s._h3)
	}

	return {}
}

// One resume of the accept task: accepts connections in batches (an accept
// error is handled as Saba does: retried at once, retried after a pause, or
// fatal for the listener), steps the HTTP/3 listener, and once shut down waits
// for every connection. .Done after server_shutdown, once every connection
// and the HTTP/3 listener finished and no codec holds a place in its coding
// limit (request_coding_limit) or job a lease on it (coding_limit_hold), or
// when the listener failed and nothing is left; then server_destroy (from
// on_done).
server_resume :: proc(s: ^Server) -> Resume_Result {
	if !server_valid(s) {
		return .Done
	}

	if !owner_resume(s._task, "server_resume") {
		return .Done
	}

	result := Resume_Result.Waiting

	if sync.atomic_load(&s._shutdown) && !sync.atomic_load(&s._draining) {
		server_drain(s)
	}

	server_records_tend(s)

	if !sync.atomic_load(&s._draining) && s._listening {
		result = server_combine(result, server_accept(s))
	}

	if s._h3_on {
		if step := h3_server_resume(&s._h3); step == .Done {
			if failure := h3_server_failure(&s._h3); failure != nil && s._failure == nil {
				s._failure = failure
			}

			h3_server_destroy(&s._h3)
			s._h3_on = false
		} else {
			result = server_combine(result, step)
		}
	}

	if !sync.atomic_load(&s._draining) && !s._listening && !s._h3_on {
		// The listener failed and there is no HTTP/3: nothing more arrives.
		server_drain(s)
	}

	if !sync.atomic_load(&s._draining) {
		return result
	}

	if s._stop != {} && !s._stragglers && deadline_expired(s._runtime, s._stop) {
		s._stragglers = true
		sync.lock(&s._mutex)
		for conn in s._connections {
			_ = cancel(s._runtime, &conn.task)
		}

		sync.unlock(&s._mutex)
	}

	sync.lock(&s._mutex)
	open := len(s._connections)
	sync.unlock(&s._mutex)
	if open == 0 && !s._h3_on {
		return server_codecs_step(s)
	}

	if s._stop != {} && !s._stragglers {
		if error := sleep_until_earlier(s._runtime, s._stop); error == nil {
			return .Yield
		}
	}

	return result
}

// Stops the server from any thread: it accepts no more, tells every
// connection and the HTTP/3 listener to finish their open requests, and
// cancels what is still open at deadline (zero: waits however long they take).
// An HTTP/2 connection sends GOAWAY with 2^31-1 and a PING, then, one round
// trip later, GOAWAY with the last request it processed (h2_server_shutdown,
// RFC 9113 section 6.8): a request the client sends after that comes back not
// processed; a client that answers no PING within response_timeout is cut
// off with .Deadline_Exceeded (h2_server_shutdown). A websocket session never finishes by itself:
// over HTTP/1.1, HTTP/2 and HTTP/3 alike the server closes it with 1001
// (going away, RFC 6455 section 7.4.1), and it ends once the client answers
// the Close or at the session's close_timeout. server_resume then returns
// .Done once everything finished.
// deadline is taken as given: one of another runtime's epoch, or hand-built,
// is not refused (client_shutdown and the exchange begins refuse such a
// Deadline with .Invalid_Config) and is compared as a plain time, so the
// drain may end at once or run to the requests' own timeouts. Known and
// kept as is (adversarial review 2026-12): the signature is void and cannot
// refuse, and changing it is not worth the API break. Pass a Deadline of
// s's runtime (deadline_after).
server_shutdown :: proc(s: ^Server, deadline: Deadline) {
	if s == nil || !any_thread_enter(&s._gate) {
		return
	}

	defer any_thread_leave(&s._gate)
	if s._self != s {
		return
	}

	if !sync.atomic_load(&s._shutdown) {
		sync.atomic_store(&s._stop_at, deadline.at)
		sync.atomic_store(&s._stop_epoch, deadline.epoch)
		sync.atomic_store(&s._shutdown, true)
	}

	_ = signal_wake(s._signal)
}

// The guard of a record that a procedure may reach from another thread
// (server_shutdown, h2_server_shutdown, h3_server_wake and
// h3_server_shutdown, h1_server_shutdown, h1_server_stats and
// h2_server_stats). Such a call enters before it
// reads the record and leaves when it is done. The record's release closes the
// gate and waits for the calls inside, then zeroes the record before the gate
// (any_thread_zero): the wake signal is not freed under a call that already
// read it, and a call that comes later finds the gate closed. Without it a
// shutdown could set the flag, the task could see it, finish and be destroyed,
// and the shutdown's wake then locked a freed signal.
Any_Thread_Gate :: struct {
	callers: int,
	closed:  bool,
}

// True when the caller may read the record; it then calls any_thread_leave.
any_thread_enter :: proc(g: ^Any_Thread_Gate) -> bool {
	sync.atomic_add(&g.callers, 1)
	if sync.atomic_load(&g.closed) {
		sync.atomic_sub(&g.callers, 1)
		return false
	}

	return true
}

any_thread_leave :: proc(g: ^Any_Thread_Gate) {
	sync.atomic_sub(&g.callers, 1)
}

// Closes the gate and waits for the calls inside it. A call holds it for one
// flag store and one wake, which detach would wait for anyway.
any_thread_close :: proc(g: ^Any_Thread_Gate) {
	sync.atomic_store(&g.closed, true)
	for sync.atomic_load(&g.callers) > 0 {
		sync.cpu_relax()
	}
}

// Zeroes the record up to its gate, its last field, which stays closed: a
// plain write over the gate would race a call counting itself in and out.
any_thread_zero :: proc(record: rawptr, gate_offset: uintptr) {
	mem.zero(record, int(gate_offset))
}

// The accept task's on_cancel: closes the listener and the HTTP/3 listener
// (whose handlers run once more with request_closed), cancels every
// connection and waits until they all retired, and then until no codec holds
// a place in the server's coding limit (request_coding_limit) and no job a
// lease on it (coding_limit_hold): a job a handler offloaded may still encode
// with it after its request ended. Return its result.
server_cancel :: proc(s: ^Server) -> Resume_Result {
	if !server_valid(s) {
		return .Done
	}

	if !owner_resume(s._task, "server_cancel") {
		return .Done
	}

	if !s._cancelled {
		s._cancelled = true
		if s._listening {
			_ = close(s._listener)
			s._listening = false
		}

		server_close_parked(s)
	}

	// The HTTP/3 listener waits for its listeners on other workers; the last
	// to end wakes this task.
	if s._h3_on && h3_server_cancel(&s._h3) == .Done {
		h3_server_destroy(&s._h3)
		s._h3_on = false
	}

	sync.lock(&s._mutex)
	for conn in s._connections {
		_ = cancel(s._runtime, &conn.task)
	}

	open := len(s._connections)
	sync.unlock(&s._mutex)

	// A retiring connection wakes this task through the server's signal.
	if open > 0 || s._h3_on {
		return .Waiting
	}

	return server_codecs_step(s)
}

// How often a server whose connections ended looks again for codecs and
// leases on its coding limit: nothing signals their release.
SERVER_CODING_POLL :: 10 * time.Millisecond

// The last step of a server whose connections ended: .Done once no codec
// holds a place in its coding limit and no borrower a lease
// (coding_limit_hold), which point at the server; until then it sleeps
// SERVER_CODING_POLL. A counted codec or lease that is never given back
// stops the server's end, and so the runtime's join: a leak, which test builds
// assert on SERVER_CLOSE_TIMEOUT after the wait began. While the runtime
// stops, the scheduler resumes a cancelled task that waits at once (as every
// teardown wait), so the step runs until the borrower ends.
server_codecs_step :: proc(s: ^Server) -> Resume_Result {
	if !coding_limit_busy(&s._coding) {
		return .Done
	}

	if s._codecs_since == {} {
		s._codecs_since = time.tick_now()
	}

	when ODIN_TEST {
		waited := time.tick_since(s._codecs_since)
		assert(waited < SERVER_CLOSE_TIMEOUT, "a counted codec or lease outlives its server")
	}

	if error := sleep_until(s._runtime, deadline_after(s._runtime, SERVER_CODING_POLL));
	   error == .Pending {
		return .Waiting
	}

	return .Yield
}

// Releases what the server holds. Call it from the accept task's on_done,
// once server_resume or server_cancel returned .Done. The server is zero
// after it.
server_destroy :: proc(s: ^Server) {
	if s == nil || s._self != s {
		return
	}

	if !owner_or_idle(s._task, "server_destroy") {
		return
	}

	when ODIN_TEST {
		// A codec or lease on the server's limit points at it.
		assert(!coding_limit_busy(&s._coding), "a codec outlives its server")
	}

	server_release(s)
}

// The TCP port the server listens on; 0 without a TCP listener.
server_port :: proc(s: ^Server) -> int {
	if !server_valid(s) {
		return 0
	}

	return s._port
}

// The UDP port of the HTTP/3 listener; 0 without one.
server_quic_port :: proc(s: ^Server) -> int {
	if !server_valid(s) {
		return 0
	}

	return s._quic_port
}

// The HTTP/3 listener's stats (h3_server_stats), as they were when it
// began, so they stay readable after it ended; zero only when the server has
// no HTTP/3 listener.
server_h3_stats :: proc(s: ^Server) -> H3_Server_Stats {
	if !server_valid(s) {
		return {}
	}

	return s._h3_stats
}

// The protocol that carries the request.
request_protocol :: proc(r: ^Server_Request) -> Protocol {
	if r == nil {
		return .HTTP1
	}

	switch _ in r._via {
	case Server_H1:
		return .HTTP1
	case Server_H2:
		return .HTTP2
	case Server_H3:
		return .HTTP3
	}

	return .HTTP1
}

// The request's strings (method, authority, path, upgrade, header names and
// values, trailers) borrow the request's storage: they are valid until the
// request ends (request_closed, or the handler's .Done for an answer it
// owns). Clone what must outlive the request.

// The request method, such as "GET". Valid until the request ends.
request_method :: proc(r: ^Server_Request) -> string {
	if r == nil {
		return ""
	}

	switch via in r._via {
	case Server_H1:
		return via.request.method
	case Server_H2:
		return via.request.method
	case Server_H3:
		return via.request.method
	}

	return ""
}

// "https" or "http".
request_scheme :: proc(r: ^Server_Request) -> string {
	if r == nil {
		return ""
	}

	switch via in r._via {
	case Server_H1:
		return via.request.scheme
	case Server_H2:
		return via.request.scheme
	case Server_H3:
		return via.request.scheme
	}

	return ""
}

// The authority: HTTP/1.1's Host (or an absolute-form target's), HTTP/2's and
// HTTP/3's :authority (HTTP/2's Host when the request carried no :authority).
// Valid until the request ends.
request_authority :: proc(r: ^Server_Request) -> string {
	if r == nil {
		return ""
	}

	switch via in r._via {
	case Server_H1:
		return via.request.authority
	case Server_H2:
		return via.request.authority
	case Server_H3:
		return via.request.authority
	}

	return ""
}

// The request target's path and query as received: HTTP/1.1's origin-form
// (an absolute-form target's path and query, "/" when it has none, its
// authority going to request_authority), HTTP/2's and HTTP/3's :path. Valid
// until the request ends.
request_path :: proc(r: ^Server_Request) -> string {
	if r == nil {
		return ""
	}

	switch via in r._via {
	case Server_H1:
		return via.request.path
	case Server_H2:
		return via.request.path
	case Server_H3:
		return via.request.path
	}

	return ""
}

// The protocol the request asks to switch to: HTTP/1.1's Upgrade (when
// Connection lists it), HTTP/2's and HTTP/3's :protocol of an extended
// CONNECT; "" otherwise. Any well-formed protocol reaches the handler, not
// only websocket: a handler answers one it does not support with 501 (Not
// Implemented), as Go's net/http leaves it to the handler. A plain CONNECT
// (no :protocol) never reaches a handler: the server answers it 501 on
// HTTP/1.1, HTTP/2 and HTTP/3 alike, since no handler can open the TCP tunnel
// it asks for.
request_upgrade :: proc(r: ^Server_Request) -> string {
	if r == nil {
		return ""
	}

	switch via in r._via {
	case Server_H1:
		return via.request.upgrade
	case Server_H2:
		return via.request.protocol
	case Server_H3:
		return via.request.protocol
	}

	return ""
}

// The declared body length: -1 when none was declared (or HTTP/1.1 chunked),
// 0 for none.
request_content_length :: proc(r: ^Server_Request) -> i64 {
	if r == nil {
		return -1
	}

	switch via in r._via {
	case Server_H1:
		return via.request.content_length
	case Server_H2:
		return via.request.content_length
	case Server_H3:
		return via.request.content_length
	}

	return -1
}

// The client certificate the TLS handshake of the request's connection
// authenticated (Accept_TLS_Config.client_auth over TCP,
// H3_Server_Config.client_auth over HTTP/3): authenticated, and the SHA-256
// of the leaf certificate. The zero value over cleartext, without client_auth,
// and when the client sent no certificate. A request that arrived as HTTP/3
// early data sees the identity the resumed session carried.
request_peer_identity :: proc(r: ^Server_Request) -> Peer_Identity {
	if r == nil {
		return {}
	}

	if via, h3 := r._via.(Server_H3); h3 {
		return via.request.peer_identity
	}

	return r._peer
}

// The value of the first field named name, compared without case. Over
// HTTP/2 and HTTP/3 the cookie fields a client split arrive as one, joined
// with "; " as RFC 9113 section 8.2.3 and RFC 9114 section 4.2.1 require.
// The value is valid until the request ends.
request_header :: proc(r: ^Server_Request, name: string) -> (string, bool) {
	for header in server_request_headers(r) {
		if http_api.ascii_equal_fold(header.name, name) {
			return header.value, true
		}
	}

	return "", false
}

// The request's fields one at a time: iter starts at zero. HTTP/2 and HTTP/3
// names are lowercase; HTTP/1.1 names are as received. Names and values are
// valid until the request ends.
request_headers_next :: proc(r: ^Server_Request, iter: ^int) -> (HTTP_Header, bool) {
	headers := server_request_headers(r)

	if iter == nil || iter^ < 0 || iter^ >= len(headers) {
		return {}, false
	}

	header := headers[iter^]
	iter^ += 1

	return header, true
}

// The request's trailer fields once they arrived; nil before, without any,
// and for HTTP/1.1 (chunked trailers are not offered). Valid until the
// request ends.
request_trailers :: proc(r: ^Server_Request) -> []HTTP_Header {
	if r == nil {
		return nil
	}

	switch via in r._via {
	case Server_H1:
		return nil
	case Server_H2:
		return via.request.trailers
	case Server_H3:
		return h3_request_trailers(via.listener, via.request.id)
	}

	return nil
}

// Reads request body bytes into buffer. .Pending: nothing yet (the handler
// runs again when bytes arrive); .EOF: the body ended; .Handle_Closed: the
// request closed; a reset request's reason otherwise (request_failure).
// HTTP/3 delivers the body whole, so it never waits. A body the handler leaves
// unread is dropped: HTTP/1.1 reads and discards up to http1.max_drain_bytes
// of it after the response to keep the connection, and closes the connection
// when more is left.
request_body_read :: proc(r: ^Server_Request, buffer: []u8) -> (int, Error) {
	if r == nil {
		return 0, .Not_Initialized
	}

	switch via in r._via {
	case Server_H1:
		if r._closed {
			return 0, server_h1_closed(r)
		}

		return h1_request_read(via.connection, buffer)
	case Server_H2:
		return h2_request_read(via.server, via.request.id, buffer)
	case Server_H3:
		return h3_request_read(via.listener, via.request.id, buffer)
	}

	return 0, .Not_Initialized
}

// Allocates the handler's per-request memory. Allocate through it only on
// the request's task, while the request is in progress (before the
// handler's final .Done); what it gave is valid until the request ends and
// goes with it, so the handler need not free it, and nothing may be freed
// through it after. An allocation past the request's room is
// .Out_Of_Memory: the handler answers 503 or 413 (response_bytes allocates
// nothing of it), streams instead, or allocates large memory from its own
// allocator. HTTP/1.1's is the request's arena (h1_request_allocator), on
// the request pools and held to request_bytes; HTTP/2's is still its stream
// scope and HTTP/3's the listener's allocator until their round of plan 148,
// which this contract already allows.
request_allocator :: proc(r: ^Server_Request) -> mem.Allocator {
	if r == nil {
		return {}
	}

	switch via in r._via {
	case Server_H1:
		return h1_request_allocator(via.connection)
	case Server_H2:
		return via.request.allocator
	case Server_H3:
		return via.request.allocator
	}

	return {}
}

// The library's own per-request storage, which an exchange may hold past the
// handler's arena (h1_request_storage_allocator): the response_bytes copy
// and the exchange's slots. HTTP/2 and HTTP/3: request_allocator's.
request_storage_allocator :: proc(r: ^Server_Request) -> mem.Allocator {
	if r == nil {
		return {}
	}

	switch via in r._via {
	case Server_H1:
		return h1_request_storage_allocator(via.connection)
	case Server_H2:
		return via.request.allocator
	case Server_H3:
		return via.request.allocator
	}

	return {}
}

// The server's cap on the heavy codecs its handlers run at once
// (Server_Config.max_encoders), for coding_encode_smaller,
// Body_Encoder_Config.limit and Body_Decoder_Config.limit, which a nil limit
// in a handler selects. Nil when the server turned the cap off. A job the
// handler offloads runs on another thread: the handler passes this limit as
// offload_submit_scoped's coding_limit, and the pool leases it from the
// submit to the job's disposal, ran or not, while the job's codecs count
// against it. The server does not finish (server_resume, server_cancel) while
// a codec holds a place or a job a lease, so the limit stays valid for the
// job however long it runs.
request_coding_limit :: proc(r: ^Server_Request) -> ^Coding_Limit {
	if r == nil || r._server == nil || r._server._config.max_encoders == SERVER_ENCODERS_OFF {
		return nil
	}

	return &r._server._coding
}

// The request ended: its response was sent whole, or it was reset
// (request_reset). Nothing the handler does reaches the peer any more; it
// releases what it holds, its exchange included, and returns .Done.
request_closed :: proc(r: ^Server_Request) -> bool {
	if r == nil {
		return true
	}

	switch via in r._via {
	case Server_H1:
		return r._closed
	case Server_H2:
		return via.request.closed
	case Server_H3:
		return via.request.closed
	}

	return true
}

// Why the request was reset (request_reset): .Peer_Reset for the peer's
// reset, .Deadline_Exceeded for a deadline, .Host_Cancelled for a server cancel or a handler
// that cancelled or failed its response, the connection's Error when it ended under the
// request, the websocket session's for an unclean close. Zero while the
// request is open and after a clean end. On the request's task.
request_failure :: proc(r: ^Server_Request) -> Error {
	if r == nil || !request_reset(r) {
		return {}
	}

	switch via in r._via {
	case Server_H1:
		return server_h1_closed(r)
	case Server_H2:
		st, error := h2_server_stream(via.server, via.request.id)

		if error != nil {
			return error
		}

		return h2_server_closed(st)
	case Server_H3:
		rec, error := h3_record_get(via.listener, via.request.id)

		if error != nil {
			return error
		}

		return h3_record_closed_error(rec)
	}

	return {}
}

// An HTTP/1.1 request's end: its reason when it was reset, .Handle_Closed otherwise.
server_h1_closed :: proc(r: ^Server_Request) -> Error {
	if r._reset && r._reason != nil {
		return r._reason
	}

	return .Handle_Closed
}

// The request ended without its response: a reset, a lost connection, a
// failed response, or the server cancelled it. request_failure says why.
request_reset :: proc(r: ^Server_Request) -> bool {
	if r == nil {
		return false
	}

	switch via in r._via {
	case Server_H1:
		return r._reset
	case Server_H2:
		return via.request.reset
	case Server_H3:
		return via.request.reset
	}

	return false
}

// Sets the minimum average rate this request's body must keep, in octets a
// second: on HTTP/2 H2_Server_Config.body_min_rate (h2_request_body_min_rate),
// on HTTP/1.1 H1_Server_Config.min_transfer_rate (h1_request_body_min_rate).
// A negative rate turns the rule off for this request, zero restores the
// server's. For a body that streams by design, such as a bidirectional call
// whose client waits for the response between messages. HTTP/3 requests have
// no such rule: .None, nothing changes.
request_body_min_rate :: proc(r: ^Server_Request, rate: int) -> Error {
	if r == nil {
		return .Not_Initialized
	}

	switch via in r._via {
	case Server_H1:
		if r._closed {
			return server_h1_closed(r)
		}

		return h1_request_body_min_rate(via.connection, rate)
	case Server_H2:
		return h2_request_body_min_rate(via.server, via.request.id, rate)
	case Server_H3:
		return {}
	}

	return .Not_Initialized
}

// Sets the minimum average rate this request's response must keep while the
// client is what holds it back, in octets a second: on HTTP/1.1
// H1_Server_Config.min_transfer_rate (h1_response_min_rate), on HTTP/2 the
// connection's H2_Server_Config.response_min_rate (h2_response_min_rate), on
// HTTP/3 the response's H3_Server_Config.response_min_rate
// (h3_response_min_rate). A negative rate turns the rule off for this
// response, zero restores the server's; on HTTP/2 a positive rate keeps the
// connection's, which is not measured while every open request turned it
// off. For a response that streams by design to a client that may read
// slowly: server-sent events, long polling. Call it before or after
// response_send. On HTTP/2 such a response may also go silent for at most
// H2_Server_Config.response_idle_timeout (5 minutes) between frames, unless
// response_deadline sets its own deadline.
response_min_rate :: proc(w: ^Server_Response, rate: int) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	r := &w._request

	switch via in r._via {
	case Server_H1:
		if r._closed {
			return server_h1_closed(r)
		}

		return h1_response_min_rate(via.connection, rate)
	case Server_H2:
		return h2_response_min_rate(via.server, via.request.id, rate)
	case Server_H3:
		return h3_response_min_rate(via.listener, via.request.id, rate)
	}

	return .Not_Initialized
}

// Sets the deadline by which this request's response must be done, as Go's
// http.ResponseController.SetWriteDeadline; zero: no deadline, for
// server-sent events or a long poll. On HTTP/2 (h2_response_deadline) it
// replaces H2_Server_Config.response_timeout, which bounds the wait for the
// response head, and response_idle_timeout, which bounds the silence once the
// head was sent: at deadline the stream is reset and the request closes with
// .Deadline_Exceeded. On HTTP/1.1 (h1_response_deadline) a request not
// answered by then gets 503 and the connection closes, and a response that
// began is cut off; the request closes with .Deadline_Exceeded too. HTTP/3
// has no such per-request deadline: .None, nothing changes; it bounds the
// wait for the head by H3_Server_Config.request_timeout and nothing after
// it.
// On the request's task; a request that already closed says why.
response_deadline :: proc(w: ^Server_Response, deadline: Deadline) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	r := &w._request

	switch via in r._via {
	case Server_H1:
		if r._closed {
			return server_h1_closed(r)
		}

		return h1_response_deadline(via.connection, deadline)
	case Server_H2:
		return h2_response_deadline(via.server, via.request.id, deadline)
	case Server_H3:
		return {}
	}

	return .Not_Initialized
}

// A producer for work on another thread that answers this request: the
// request's one Deferred, begun on the task that owns the request. Hand it to
// the worker; its deferred_producer_complete wakes that task, which calls the handler
// again, and the handler answers there. Release each producer with
// deferred_producer_release. The Deferred ends with the request.
request_defer :: proc(r: ^Server_Request) -> (Deferred_Producer, Error) {
	if r == nil {
		return {}, .Not_Initialized
	}

	switch via in r._via {
	case Server_H1:
		conn := r._owner

		if error := task_check(&conn.task); error != nil {
			return {}, error
		}

		if r._closed {
			return {}, server_h1_closed(r)
		}

		if !conn.deferred_begun {
			if begun := deferred_begin(&conn.deferred, conn.server._runtime, &conn.task);
			   begun != nil {
				return {}, begun
			}

			conn.deferred_begun = true
		}

		return deferred_producer(&conn.deferred)
	case Server_H2:
		return h2_request_defer(via.server, via.request.id)
	case Server_H3:
		return h3_request_defer(via.listener, via.request.id)
	}

	return {}, .Not_Initialized
}

// Initialises x for the answer to the request: .HEAD for a HEAD request,
// .GET otherwise (the method only selects the body rules), allocated from
// request_storage_allocator. Then exchange_respond, exchange_submit and
// exchange_finish produce it, and response_send hands it over. .Wrong_Phase
// for an x already initialised, .Capacity when the request's budget refuses,
// the allocator's mem.Allocator_Error when an allocation fails.
response_exchange_init :: proc(
	w: ^Server_Response,
	x: ^Exchange_Body,
	config: Exchange_Config = {},
) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	if x == nil {
		return General_Error.Invalid_Config
	}

	r := &w._request
	method := HTTP_Method.HEAD if request_method(r) == "HEAD" else .GET

	return server_exchange_error(exchange_init(x, method, config, request_storage_allocator(r)))
}

// An exchange_* error as the facade's (docs/errors.md, section 3): a budget's
// refusal is .Capacity, a head the HTTP rules refuse .Invalid_Config; the
// rest (.Wrong_Phase, an allocator's error) as it is.
server_exchange_error :: proc(error: Error) -> Error {
	#partial switch cause in error {
	case Budget_Scope_Error:
		#partial switch cause {
		case .Invalid_Config, .Invalid_Handle, .Foreign_Root:
			return General_Error.Invalid_Config
		}

		return .Capacity
	case HTTP_Error:
		return General_Error.Invalid_Config
	}

	return error
}

// Answers the request with x, whose head is committed (exchange_respond) and
// whose body the handler goes on submitting: h1_respond, h2_respond or
// h3_respond. x stays the handler's: keep it alive until request_closed, then
// destroy it (exchange_destroy) before returning .Done.
//
// A head the exchange accepted but the request's protocol cannot carry is
// .Capacity, and nothing was sent: the handler may still answer otherwise.
// HTTP/1.1 carries http.MAX_HEADER_SIZE octets of head, its status line and
// framing fields (Connection, Date, Content-Length or Transfer-Encoding)
// counted. HTTP/2 carries Server_Config.http2's limits.header_fields fields
// and a section of limits.header_list_bytes (each name and value and 32
// octets a field), its :status, content-length and date counted. HTTP/3
// carries H3_RESPONSE_FIELDS fields besides :status, and a QPACK block of
// http3.RESPONSE_BLOCK_BYTES octets (h3_response_block_bound). A limit the
// peer advertised (SETTINGS_MAX_HEADER_LIST_SIZE,
// SETTINGS_MAX_FIELD_SECTION_SIZE) is met only when the head is sent, after
// response_send returned.
response_send :: proc(w: ^Server_Response, x: ^Exchange_Body) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	if x == nil {
		return General_Error.Invalid_Config
	}

	r := &w._request

	switch via in r._via {
	case Server_H1:
		if r._closed {
			return server_h1_closed(r)
		}

		if error := h1_respond(via.connection, x); error != nil {
			return error
		}

		r._exchange = x
		r._answered = true
		return {}
	case Server_H2:
		error := h2_respond(via.server, via.request.id, x)
		r._answered = r._answered || error == nil
		return error
	case Server_H3:
		error := h3_respond(via.listener, via.request.id, x)
		r._answered = r._answered || error == nil
		return error
	}

	return .Not_Initialized
}

// Answers the request with status, headers and body in one call. The body is
// copied, so the caller's slice may go away: on HTTP/1.1 into the
// connection's response buffer when the head and body fit in it
// (h1_respond_bytes), otherwise into storage from request_storage_allocator
// (charged to the request's budget). The server owns the exchange and frees
// it when the request closes: the handler may return .Done right after, and
// is not called again. A HEAD request, and a status without a body (304), get
// the head with content-length len(body) and no body. On error nothing was
// answered: .Wrong_Phase when the request was already answered
// (response_send, a websocket refusal or response_bytes before),
// .Handle_Closed or the reset's reason (request_failure) when it closed,
// .Capacity when the budget refuses the copy, the allocator's
// mem.Allocator_Error, .Invalid_Config for a head the exchange refuses (a
// body on a 204, an invalid field).
response_bytes :: proc(
	w: ^Server_Response,
	status: int,
	body: []u8,
	headers: []HTTP_Header = nil,
) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	r := &w._request

	if r._via == nil {
		return .Not_Initialized
	}

	if r._owned || r._answered || r._exchange != nil {
		return .Wrong_Phase
	}

	if request_closed(r) {
		return request_failure(r) if request_reset(r) else .Handle_Closed
	}

	if via, h1 := r._via.(Server_H1); h1 {
		fitted, error := h1_respond_bytes(via.connection, status, headers, body)

		if error != nil {
			return error
		}

		if fitted {
			r._answered, r._inline = true, true
			return {}
		}
	}

	config: Exchange_Config
	if len(body) > 0 {
		// One chunk holds the whole body.
		config.chunk_capacity = 1
		config.max_retained_bytes = len(body)
		config.max_response_body_bytes = i64(len(body))
	}

	x := &r._answer

	if error := response_exchange_init(w, x, config); error != nil {
		return error
	}

	if error := server_answer_fill(r, x, status, body, headers); error != nil {
		exchange_destroy(x)
		return error
	}

	if error := response_send(w, x); error != nil {
		exchange_destroy(x)
		return error
	}

	r._owned = true

	return {}
}

// response_bytes with a string body.
response_text :: proc(
	w: ^Server_Response,
	status: int,
	text: string,
	headers: []HTTP_Header = nil,
) -> Error {
	return response_bytes(w, status, transmute([]u8)text, headers)
}

// Commits the head of response_bytes' answer, submits its body copy and
// finishes it.
server_answer_fill :: proc(
	r: ^Server_Request,
	x: ^Exchange_Body,
	status: int,
	body: []u8,
	headers: []HTTP_Header,
) -> Error {
	head := HTTP_Response_Head {
		status         = status,
		headers        = headers,
		content_length = i64(len(body)),
	}

	if error := exchange_respond(x, head); error != nil {
		return server_exchange_error(error)
	}

	method := "HEAD" if request_method(r) == "HEAD" else "GET"

	if len(body) > 0 && http_api.response_body_allowed(status, method) {
		allocator := request_storage_allocator(r)
		storage, allocation := budget.allocate_pinned(allocator, len(body))

		if allocation != nil {
			return budget_allocator_failure(allocation)
		}

		copy(storage, body)
		chunk, taken := owned_api.take_slice(&storage, allocator)

		if taken != nil {
			// take_slice refuses only what allocate_pinned never returns.
			mem.free_bytes(storage, allocator)
			return internal_fault()
		}

		if submitted := exchange_submit(x, &chunk); submitted != .Accepted {
			owned_api.destroy(&chunk)
			if submitted == .Budget_Rejected {
				return .Capacity
			}

			return internal_fault()
		}
	}

	if error := exchange_finish(x); error != nil {
		return server_exchange_error(error)
	}

	return {}
}

// Sets the response trailers (copied), before the exchange reaches
// Finishing. HTTP/2 only (h2_respond_trailers); .Unsupported_Operation otherwise.
// A field that may not be a trailer (http.trailer_field_forbidden, the list
// every protocol shares) is .Reserved_Header.
response_trailers :: proc(w: ^Server_Response, trailers: []HTTP_Header) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	r := &w._request

	if via, h2 := r._via.(Server_H2); h2 {
		return h2_respond_trailers(via.server, via.request.id, trailers)
	}

	if r._via == nil {
		return .Not_Initialized
	}

	return .Unsupported_Operation
}

// Answers a websocket request with a session: an HTTP/1.1 upgrade (101), or
// an extended CONNECT over HTTP/2 or HTTP/3 (200; Server_Config.websocket must
// be set so the server advertises it). It validates the handshake, applies
// policy and initialises out as a server session with config: ws_accept_h1,
// ws_accept_h2 or ws_accept_h3.
//
// config.events.on_message is required: the handler is not called while the
// session runs, so nothing would take a held message (pull mode). A nil one
// is .Invalid_Config.
//
// The handler then keeps returning .Waiting; the session runs on the task that
// owns the request (over HTTP/1.1 the connection binds it to the Stream once
// the 101 is out). Once request_closed (the session ended, or the request was
// reset), the handler calls ws_session_destroy(out) and returns .Done. out
// must stay where it is until then.
//
// .Policy_Refused: the handshake or the policy refused the request, and the server
// answered it (400, 403 or 426 with its headers); out is not initialised, and
// the server owns the answer, as with response_bytes: the handler may return
// .Done at once.
// .Pending (HTTP/2): the tunnel's head could not be queued yet; call again
// from the handler's next run.
//
// The session's storage (its buffers, the messages it queues and the one
// it receives) is one slot of the server's ws.session pool, reserved at
// startup (Server_Config.websocket_limits): config.allocator is unused.
// .Invalid_Config: config needs more than the slot the server planned.
// .Capacity: every slot is taken (plan 148, 4.4: the handler answers 503).
ws_accept :: proc(
	r: ^Server_Request,
	w: ^Server_Response,
	policy: WS_Accept_Policy,
	out: ^WS_Session,
	config: WS_Session_Config,
) -> Error {
	if r == nil || w == nil || out == nil || r != &w._request || config.events.on_message == nil {
		return General_Error.Invalid_Config
	}

	if _, h1 := r._via.(Server_H1); h1 && r._owner != nil {
		// Checked before the handshake builds a session.
		if error := task_check(&r._owner.task); error != nil {
			return error
		}
	}

	if request_closed(r) {
		return request_failure(r) if request_reset(r) else .Handle_Closed
	}

	session := config

	if r._server != nil {
		// The session's storage is one slot of the server's ws.session pool:
		// nothing is allocated for it. A thread that is no worker, or a
		// server that planned no session, has none.
		session._slots = server_ws_slots(r._server)
		if session._slots == nil {
			return .Capacity
		}
	}

	refusal: WS_Refusal
	error: Error
	switch via in r._via {
	case Server_H1:
		refusal, error = ws_accept_h1(via.connection, via.request, policy, out, session)
		if error == nil && refusal.status == 0 {
			r._ws = out
			out._end_copy = &r._ws_end
		}
	case Server_H2:
		refusal, error = ws_accept_h2(via.server, via.request, policy, out, session)
	case Server_H3:
		refusal, error = ws_accept_h3(via.listener, via.request, policy, out, session)
	case:
		return .Not_Initialized
	}

	if error == nil && refusal.status == 0 {
		// The record knows its session until either ends (server_ws_orphan,
		// ws_session_destroy).
		r._ws = out
		out._owner_ref = &r._ws
	}

	if error != nil || refusal.status == 0 {
		return error
	}

	if answered := server_ws_refuse(w, refusal); answered != nil {
		return answered
	}

	return .Policy_Refused
}

// Sends a websocket refusal as the request's answer, from the record's own
// exchange.
server_ws_refuse :: proc(w: ^Server_Response, answer: WS_Refusal) -> Error {
	refusal := answer
	r := &w._request
	x := &r._answer

	if initialised := response_exchange_init(w, x); initialised != nil {
		return initialised
	}

	head := HTTP_Response_Head {
		status         = refusal.status,
		headers        = refusal.headers[:refusal.header_count],
		content_length = 0,
	}

	if exchange_respond(x, head) != nil || exchange_finish(x) != nil {
		exchange_destroy(x)
		// The refusal head is the server's own: a fault, not the caller's.
		return internal_fault()
	}

	if error := response_send(w, x); error != nil {
		exchange_destroy(x)
		return error
	}

	r._owned = true

	return {}
}

// ---------------------------------------------------------------------------
// The accept task.

server_valid :: proc(s: ^Server) -> bool {
	return s != nil && s._self == s
}

// Fills the defaults of a configuration and checks it.
server_config_resolve :: proc(r: ^Runtime, config: Server_Config) -> (Server_Config, bool) {
	result := config

	if result.protocols == {} {
		result.protocols = { .HTTP1, .HTTP2 }
	}

	if result.backlog == 0 {
		result.backlog = SERVER_DEFAULT_BACKLOG
	}

	if result.max_handshakes == 0 {
		result.max_handshakes = SERVER_DEFAULT_HANDSHAKES
	}

	if result.max_encoders == 0 {
		result.max_encoders = CODING_DEFAULT_MAX_ENCODERS
	}

	if result.max_connections == 0 && r != nil {
		result.max_connections = capacity(r).tasks
	}

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	_, secure := result.tls.?

	if .HTTP3 in result.protocols && !secure {
		return result, false
	}

	if secure && len(result.tls.?.certificates) == 0 && result.tls.?.get_certificate == nil {
		return result, false
	}

	if result.memory_limit < 0 || result.max_connection_duration < 0 {
		return result, false
	}

	if result.request_bytes < 0 || result.request_bytes > H1_MAX_REQUEST_BYTES {
		return result, false
	}

	result.request_bytes = server_request_bytes(result.request_bytes)
	if result.request_bytes == 0 {
		result.request_bytes = SERVER_DEFAULT_REQUEST_BYTES
	}

	// A record whose largest copy found no slot would answer 503 to a
	// request the HTTP/3 limits admit.
	if .HTTP3 in result.protocols &&
	   result.request_bytes < h3_record_request_bytes(result.http3) {
		return result, false
	}

	if result.max_handshakes < 0 && result.max_handshakes != SERVER_HANDSHAKES_OFF {
		return result, false
	}

	if result.max_encoders < 0 && result.max_encoders != SERVER_ENCODERS_OFF {
		return result, false
	}

	if result.record_wait_timeout == 0 {
		result.record_wait_timeout = SERVER_DEFAULT_RECORD_WAIT_TIMEOUT
	}

	if result.record_wait_timeout < 0 {
		return result, false
	}

	if result.record_min_rate == 0 {
		result.record_min_rate = SERVER_DEFAULT_RECORD_MIN_RATE
	}

	if result.record_min_rate < 0 {
		return result, false
	}

	if result.record_wait_shed == 0 {
		result.record_wait_shed = SERVER_RECORD_WAIT_SHED
	}

	if result.record_wait_shed < 0 {
		return result, false
	}

	if result.http1.max_connection_duration == 0 {
		result.http1.max_connection_duration = result.max_connection_duration
	}

	if result.http2.max_connection_duration == 0 {
		result.http2.max_connection_duration = result.max_connection_duration
	}

	if result.http3.max_connection_duration == 0 {
		result.http3.max_connection_duration = result.max_connection_duration
	}

	if result.backlog < 0 { return result, false }
	if result.backlog >= int(max(i32)) { return result, false }
	if result.max_connections < 0 { return result, false }

	limits, limits_valid := ws_session_config_resolve(result.websocket_limits)

	if !limits_valid { return result, false }

	result.websocket_limits = limits
	if result.max_connections_per_address < 0 { return result, false }

	if result.quic_port < 0 { return result, false }
	if result.quic_port > 65535 { return result, false }
	if result.endpoint.port < 0 { return result, false }
	if result.endpoint.port > 65535 { return result, false }

	// What the server sets itself is refused rather than overwritten.
	if budget.managed(config.http1.scope) { return result, false }
	if config.http1.connection_limits != {} { return result, false }
	if budget.managed(config.http2.scope) { return result, false }
	if config.http2.connection_limits != {} { return result, false }
	if config.http1.request_bytes != 0 { return result, false }
	if config.http3.endpoint.address != nil { return result, false }
	if config.http3.endpoint.port != 0 { return result, false }

	if tls, configured := config.tls.?; configured && (tls.next_protos != nil || tls.require_alpn) {
		return result, false
	}

	// The server fills these so HTTP/3 shares the handshake cap and the memory limit.
	if config.http3.handshake_admit != nil { return result, false }
	if config.http3.handshake_release != nil { return result, false }
	if config.http3.handshake_user != nil { return result, false }
	if config.http3.request_pools != nil { return result, false }
	if config.http3.record_blocks != nil { return result, false }

	if result.websocket {
		result.http2.enable_connect_protocol = true
		result.http3.enable_connect_protocol = true
	}

	if result.no_continue {
		result.http1.no_continue = true
		result.http2.no_continue = true
		result.http3.no_continue = true
	}

	result.http1.scope = result.scope
	result.http1.connection_limits = result.connection_limits
	result.http1.request_bytes = result.request_bytes
	if result.http1.allocator.procedure == nil {
		result.http1.allocator = result.allocator
	}

	return result, true
}

// The ALPN list a TLS connection offers, in server preference order.
server_alpn :: proc(protocols: bit_set[Protocol]) -> (alpn: [2]string, count: int) {
	if .HTTP2 in protocols {
		alpn[count] = ALPN_H2
		count += 1
	}

	if .HTTP1 in protocols {
		alpn[count] = ALPN_HTTP1
		count += 1
	}

	return
}

// Which facade serves a connection: ALPN over TLS; over cleartext HTTP/2 only
// with prior knowledge (protocols exactly { .HTTP2 }).
server_choose :: proc(protocols: bit_set[Protocol], secure: bool, negotiated: string) -> Protocol {
	if !secure {
		return .HTTP2 if protocols & { .HTTP1, .HTTP2 } == { .HTTP2 } else .HTTP1
	}

	switch negotiated {
	case ALPN_H2:
		return .HTTP2
	case ALPN_HTTP1:
		return .HTTP1
	}

	return .HTTP1 if .HTTP1 in protocols else .HTTP2
}

// The listener's error policy (Saba accept_error_action). Linux reports an
// error pending on the connection being accepted as the error of accept
// itself, and accept(2) says to accept again. EOPNOTSUPP also means the
// listener is not a stream socket, which cannot be true once it accepted one.
server_accept_action :: proc(error: Error, accepted: bool) -> Server_Accept_Action {
	if !is_network_error(error) {
		return .Fatal
	}

	cause, _ := error.(net.Accept_Error)

	#partial switch cause {
	case .Invalid_Argument, .Not_Listening:
		return .Fatal
	case .Unsupported_Socket:
		return .Retry if accepted else .Fatal
	case .Aborted, .Network_Unreachable:
		return .Retry
	}

	return .Backoff
}

// A batch of accepts (Saba accept_connections).
server_accept :: proc(s: ^Server) -> Resume_Result {
	if s._retry != {} {
		if !deadline_expired(s._runtime, s._retry) {
			if sleep_until_earlier(s._runtime, s._retry) == .Pending {
				return .Waiting
			}
		}

		s._retry = {}
	}

	for _ in 0 ..< SERVER_ACCEPT_BATCH {
		if s._parked_on {
			if server_admit(s, s._parked) {
				return server_accept_hold(s)
			}

			s._parked_on = false
		}

		if !server_handshake_room(s) {
			return server_accept_hold(s)
		}

		if !server_accept_slot(s) {
			return .Waiting
		}

		socket, error := accept(s._listener)

		switch error {
		case nil:
			s._accepted = true
			if server_admit(s, socket) {
				s._parked = socket
				s._parked_on = true

				return server_accept_hold(s)
			}

			continue
		case .Pending:
			return .Waiting
		case .Host_Cancelled, .Handle_Closed:
			s._listening = false
			server_close_parked(s)
			return .Yield
		}

		switch server_accept_action(error_from_runtime(error), s._accepted) {
		case .Fatal:
			_ = close(s._listener)
			s._listening = false
			server_close_parked(s)
			if s._failure == nil {
				s._failure = error_from_runtime(error)
			}

			return .Yield
		case .Retry:
			continue
		case .Backoff:
			s._retry = deadline_after(s._runtime, SERVER_ACCEPT_RETRY)
			if sleep_until_earlier(s._runtime, s._retry) == .Pending {
				return .Waiting
			}

			return .Yield
		}
	}

	return .Yield
}

// The accept task stops accepting at the handshake cap. Newcomers wait in the
// listen queue, as actix holds its accept loop while its workers are at their
// TLS cap: closing one would fail a client the server could serve a moment
// later. A slot given back wakes the task; SERVER_ACCEPT_RETRY bounds the wait
// for a handshake to become evictable.
server_accept_hold :: proc(s: ^Server) -> Resume_Result {
	again := deadline_after(s._runtime, SERVER_ACCEPT_RETRY)

	if sleep_until_earlier(s._runtime, again) == .Pending {
		return .Waiting
	}

	return .Yield
}

// Whether a connection slot is free for the next accept. With none (plan
// 148, 4.4: the connection pool is empty), the accept task stops polling
// the listener, newcomers waiting in its queue, until a retiring
// connection gives a slot back and wakes it: false, the task to return
// .Waiting. A server built by hand without the pool always has room.
server_accept_slot :: proc(s: ^Server) -> bool {
	pool := s._records_pools.connections

	if pool == nil {
		return true
	}

	waiter := &s._slot_waiter

	if budget.block_pool_ready(pool, 1) || !budget.block_pool_wait(pool, waiter, 1) {
		// Ends a wait the slot ended, its ticket given up.
		budget.block_pool_wait_end(pool, waiter)
		return true
	}

	return false
}

// Wakes the accept task for a connection slot given back: a Block_Waiter's
// wake, under the pool's lock, so it only schedules the task.
server_accept_slot_wake :: proc(user: rawptr) -> bool {
	s := cast(^Server)user

	return signal_wake(s._signal)
}

// Closes the socket the accept task parked, once it stops accepting for good,
// and ends its wait for a connection slot, on its own thread as the pool's
// waiters must.
server_close_parked :: proc(s: ^Server) {
	if s._records_pools.connections != nil {
		budget.block_pool_wait_end(s._records_pools.connections, &s._slot_waiter)
	}

	if s._parked_on {
		net.close(s._parked)
		s._parked_on = false
	}
}

// What an accepted TCP socket asks for as its send buffer, before adopt.
// Linux doubles the value (socket(7)) and reports the socket writable only
// once about a third of that buffer has drained, and it locks the size so
// autotune cannot grow it. 512 KiB becomes about 1 MiB, and that third is
// about 350 KiB: a peer reading 110 KiB/s is writable again inside the
// default 5 s HTTP/1.1 write stall. A peer slower than about 70 KiB/s can
// still sit past it. A failed request leaves the system's buffer.
SERVER_SEND_BUFFER :: 512 * 1024

// Caps the send buffer of a socket the server is about to serve. Failure is
// not fatal: the connection is still served on the system's buffer.
server_limit_send_buffer :: proc(socket: net.TCP_Socket) {
	_ = net.set_option(socket, .Send_Buffer_Size, SERVER_SEND_BUFFER)
}

// Fractions of memory_limit. Envoy's overload lines, fixed so a host does not
// gain two more knobs. A limit under 100 bytes rounds a line to zero, and any
// held byte is then past it; a host sets a real ceiling.
SERVER_LOAD_SHED :: 95
SERVER_LOAD_STOP :: 98

server_accounted_bytes :: proc(s: ^Server) -> i64 {
	n := load_gauge_bytes(&s._gauge)

	if budget.managed(s._config.scope) {
		view, error := budget.snapshot(s._config.scope)

		if error == .None {
			n += i64(view.used.bytes)
		}
	}

	return n
}

server_load_reached :: proc(used, limit: i64, percent: int) -> bool {
	if limit <= 0 || used <= 0 {
		return false
	}

	return used >= limit / 100 * i64(percent)
}

// Idle: an HTTP/1.1 connection waiting for a request head with nothing
// buffered, or an HTTP/2 connection with no stream. A handshake, a websocket
// and a request in progress are left alone. On the connection's task only: it
// reads the facades' fields; other threads read conn.idle.
server_connection_idle :: proc(conn: ^Server_Connection) -> bool {
	switch conn.phase {
	case .Serve_H1:
		h := &conn.h1

		return h._self == h &&
			h._phase == .Head &&
			!conn.active &&
			h._used == 0 &&
			!sync.atomic_load(&h._shutdown)
	case .Serve_H2:
		h := conn.h2

		return h._self == h && !sync.atomic_load(&h._shutdown) && !h2_server_any_request(h)
	case .Begin, .Handshake, .Choose, .Serve_WS, .Close, .Abort, .Quiesce, .Finished:
	}

	return false
}

// Asks an idle connection to finish, from any thread: the facades' shutdown
// goes through their gates, so a connection retiring meanwhile is left alone.
// protocol was written before serving was published.
server_connection_shed :: proc(conn: ^Server_Connection) {
	if !sync.atomic_load(&conn.serving) {
		return
	}

	switch conn.protocol {
	case .HTTP1:
		h1_server_shutdown(&conn.h1, {})
	case .HTTP2:
		h2_server_shutdown(conn.h2, {})
	case .HTTP3:
	}
}

// Closes idle connections so their counted buffers die with them. Under the
// server mutex, as server_drain tells connections to finish: the connection
// stays allocated while it is listed, its idleness is the flag its task
// published, and shutdown only enqueues the connection task.
server_shed_idle :: proc(s: ^Server) {
	sync.lock(&s._mutex)
	for conn in s._connections {
		if sync.atomic_load(&conn.idle) {
			server_connection_shed(conn)
		}
	}

	sync.unlock(&s._mutex)
}

// True when this connection may be accepted. A limit of zero accepts and
// sheds nothing. At the shed line, idle connections are asked to finish; at
// the stop line the caller refuses the newcomer as well.
server_load_admit :: proc(s: ^Server) -> bool {
	limit := s._config.memory_limit

	if limit <= 0 {
		return true
	}

	used := server_accounted_bytes(s)

	if server_load_reached(used, limit, SERVER_LOAD_SHED) {
		server_shed_idle(s)
	}

	return !server_load_reached(used, limit, SERVER_LOAD_STOP)
}

// HTTP/3 calls this before it allocates a new connection. False refuses the
// Initial. A true return reserved a handshake slot when the cap is on, which
// server_h3_handshake_release gives back.
server_h3_handshake_admit :: proc(user: rawptr) -> bool {
	s := cast(^Server)user

	if s == nil || !server_load_admit(s) {
		return false
	}

	cap := s._config.max_handshakes

	if cap == SERVER_HANDSHAKES_OFF {
		return true
	}

	sync.lock(&s._mutex)
	defer sync.unlock(&s._mutex)
	if s._handshakes >= cap {
		victim := server_handshake_victim(s, rt.clock_tick())

		if victim == nil {
			return false
		}

		server_handshake_evict(s, victim)

		return true
	}

	s._handshakes += 1

	return true
}

server_h3_handshake_release :: proc(user: rawptr) {
	s := cast(^Server)user

	if s == nil || s._config.max_handshakes == SERVER_HANDSHAKES_OFF {
		return
	}

	sync.lock(&s._mutex)
	s._handshakes -= 1
	held := s._held
	s._held = false
	sync.unlock(&s._mutex)
	if held {
		_ = signal_wake(s._signal)
	}
}

// A connection is left waiting for a unit of TLS records. A wait that
// begins is counted and wakes the accept task to look for a unit to free
// (server_records_tend), which keeps tending on its own timer while any
// connection waits; a wait that goes on wakes nothing. On the connection's
// task.
server_record_wait_begun :: proc(user: rawptr, begins: bool) {
	conn := cast(^Server_Connection)user
	s := conn.server

	if !begins do return
	sync.atomic_add(&s._record_waits, 1)
	_ = signal_wake(conn.signal)
}

// Whether a connection may begin to wait for a unit of TLS records. Past
// record_wait_shed times the pool's units of queued waiters, the newest
// waiter of the lowest class present is shed: a new connection arriving is
// itself the newest new one, and is refused; an established one arriving
// closes the newest queued new connection instead and queues, so new
// demand cannot crowd out established connections. Only with no new
// waiter left is an established one shed. Each shed is closed (it holds no
// unit, so that is cheap) and counted. On the connection's task.
server_record_wait_admit :: proc(user: rawptr) -> bool {
	conn := cast(^Server_Connection)user
	s := conn.server
	records := &s._records.records
	units := records.count / TLS_UNIT_RECORDS
	queued := sync.atomic_load(&records.overflow.waiting)

	if queued < s._config.record_wait_shed * max(units, 1) {
		return true
	}

	sync.atomic_add(&s._record_wait_sheds, 1)

	if !conn._records.established {
		return false
	}

	// The newest new connection in the queue makes room.
	shard := &records.pools[max(conn._records.worker, 1) - 1]

	return budget.block_pool_newest(shard, 1, server_record_wait_shed_skip, server_record_wait_shed)
}

// A waiter already cut, or with no task to cut: not shed again.
server_record_wait_shed_skip :: proc(waiter: ^budget.Block_Waiter) -> bool {
	source := cast(^TLS_Record_Source)waiter.user

	return source.task == nil || cancelled(source.task)
}

// Sheds a queued waiter: its connection is cut. Under its pool's wait_mu,
// as a wake: it only schedules the cut.
server_record_wait_shed :: proc(waiter: ^budget.Block_Waiter) {
	source := cast(^TLS_Record_Source)waiter.user
	_ = cancel(source.runtime, source.task)
}

// The octets a second a holder of a unit must move on its peer to keep it
// while waiting connections number waiting: record_min_rate times one plus
// the queued waiters per unit, the queue counted up to record_wait_shed
// times the units. The attacker who makes the pressure pays for it.
server_record_evict_floor :: proc(s: ^Server, waiting: int) -> f64 {
	units := max(s._records.records.count / TLS_UNIT_RECORDS, 1)
	queued := min(waiting, s._config.record_wait_shed * units)

	return f64(s._config.record_min_rate) * (1 + f64(queued) / f64(units))
}

// While connections wait for a unit of TLS records (plan 148, 4.4), frees
// units for them and bounds their waits; on the accept task, again every
// SERVER_RECORD_TEND until none waits.
//
// A unit goes back only once its connection has every record home, so a
// connection that holds one while it waits on its peer, such as a record
// the peer left partial, keeps it from the waiters for as long as the peer
// likes (record_timeout bounds one record, not a peer that finishes each
// just in time). The connections that held their unit parked on their peer
// for SERVER_RECORD_EVICT_QUIET in all, and moved less than record_min_rate
// in that time, are cut, the least progress first, as many as connections
// wait for units not on their way back already (SERVER_RECORD_EVICT_BATCH
// at most per pass): their units go to the waiters in turn. A transfer
// above the floor, however slow, keeps its unit. A connection that waited longer
// than record_wait_timeout is cut too, so the pool's exhaustion does not
// hold what its waiters hold for longer.
server_records_tend :: proc(s: ^Server) {
	if s._records.storage == nil {
		return
	}

	records := &s._records.records
	waiting := sync.atomic_load(&records.overflow.waiting)

	// Woken waiters wait as well, until they took their unit or queue again:
	// a pool publishes its least queued or woken ticket in one store.
	for &pool in records.pools {
		if budget.block_pool_least(&pool) != max(u64) do waiting = max(waiting, 1)
	}

	if waiting == 0 {
		return
	}

	// One scan per SERVER_RECORD_TEND, however often the task wakes.
	tick := rt.clock_tick()
	next := time.tick_add(s._tend_last, SERVER_RECORD_TEND)

	if s._tend_last != {} && time.tick_diff(tick, next) > 0 {
		wait := time.tick_diff(tick, next)
		_ = sleep_until_earlier(s._runtime, deadline_after(s._runtime, wait))
		return
	}

	s._tend_last = tick
	now := i64(tick._nsec)
	quiet := i64(SERVER_RECORD_EVICT_QUIET)
	limit := i64(s._config.record_wait_timeout)
	rate := server_record_evict_floor(s, waiting)
	victims: [SERVER_RECORD_EVICT_BATCH]^Server_Connection
	least: [SERVER_RECORD_EVICT_BATCH]f64
	found := 0
	// Units on their way back (in the overflow) serve waiters already.
	coming := sync.atomic_load(&records.overflow.spares) / TLS_UNIT_RECORDS
	want := min(max(waiting - coming, 0), SERVER_RECORD_EVICT_BATCH)
	sync.lock(&s._mutex)

	for conn in s._connections {
		// Cut already: neither counted again nor chosen.
		if cancelled(&conn.task) {
			continue
		}

		since := sync.atomic_load(&conn._records.wait_since)

		if since != 0 && now - since > limit {
			if cancel(s._runtime, &conn.task) == nil {
				sync.atomic_add(&s._record_wait_cuts, 1)
			}

			continue
		}

		// Parked on its peer while holding a unit: evictable once it parked so
		// SERVER_RECORD_EVICT_QUIET in all and moved less than the floor in
		// that time. Ranked by progress, octets per parked second, least
		// first.
		at := sync.atomic_load(&conn.unit_parked_at)

		if at == 0 || want == 0 {
			continue
		}

		total := sync.atomic_load(&conn.unit_parked_for) + max(now - at, 0)
		moved := sync.atomic_load(&conn.unit_moved)

		if total < quiet || f64(moved) >= rate * f64(total) / f64(time.Second) {
			continue
		}

		if state, error := task_state(s._runtime, &conn.task); error != nil || state != .Waiting {
			continue
		}

		progress := f64(moved) * f64(time.Second) / f64(total)
		at_index := found

		if found < want {
			found += 1
		} else if progress < least[want - 1] {
			at_index = want - 1
		} else {
			continue
		}

		for at_index > 0 && least[at_index - 1] > progress {
			victims[at_index], least[at_index] = victims[at_index - 1], least[at_index - 1]
			at_index -= 1
		}

		victims[at_index], least[at_index] = conn, progress
	}

	for victim in victims[:found] {
		// Parked a moment ago: a cancel of a task that ran meanwhile still
		// cuts it, as the peer kept the unit that long.
		if cancel(s._runtime, &victim.task) == nil {
			sync.atomic_add(&s._record_evictions, 1)
		}
	}

	sync.unlock(&s._mutex)
	_ = sleep_until_earlier(s._runtime, deadline_after(s._runtime, SERVER_RECORD_TEND))
}

// Whether the accept task may take one more connection under max_handshakes:
// a slot is free, or a handshake waiting on its client can be evicted
// (server_handshake_victim). Without either the accept task stops accepting
// until a slot is given back, which wakes it, or SERVER_ACCEPT_RETRY passes,
// after which it looks for a victim again. The answer can be stale by the
// time server_admit runs: an HTTP/3 listener on another worker may take the
// last slot, and the victim may wake or receive its ClientHello. server_admit
// then holds the socket instead of closing it.
server_handshake_room :: proc(s: ^Server) -> bool {
	_, secure := s._config.tls.?
	cap := s._config.max_handshakes

	if !secure || cap == SERVER_HANDSHAKES_OFF {
		return true
	}

	sync.lock(&s._mutex)
	defer sync.unlock(&s._mutex)
	if s._handshakes < cap || server_handshake_victim(s, rt.clock_tick()) != nil {
		s._held = false

		return true
	}

	s._held = true

	return false
}

// Gives back one handshake slot reserved at accept. Safe to call again, and
// after server_handshake_evict handed the slot to a newcomer.
server_handshake_release :: proc(conn: ^Server_Connection) {
	if conn == nil {
		return
	}

	s := conn.server
	held := false
	sync.lock(&s._mutex)
	if conn.handshake {
		conn.handshake = false
		s._handshakes -= 1
		held = s._held
		s._held = false
	}

	sync.unlock(&s._mutex)
	if held && conn.signal != {} {
		_ = signal_wake(conn.signal)
	}
}

// The TCP handshake a newcomer at a full cap may take the slot of: the one
// that has waited longest on its client, among those that hold a slot, have
// not delivered a complete TLS record, first waited for one at least
// SERVER_HANDSHAKE_EVICT_QUIET before now and are still parked waiting. A
// connection not yet run, or woken and queued behind busy workers, is the
// server's delay, not its client's, and is never chosen. Nil when none. The
// caller holds s._mutex.
server_handshake_victim :: proc(s: ^Server, now: time.Tick) -> ^Server_Connection {
	victim: ^Server_Connection

	for conn in s._connections {
		if !conn.handshake || !conn.waited || sync.atomic_load(&conn.hello) {
			continue
		}

		if time.tick_diff(conn.waited_since, now) < SERVER_HANDSHAKE_EVICT_QUIET {
			continue
		}

		if state, error := task_state(s._runtime, &conn.task); error != nil || state != .Waiting {
			continue
		}

		if victim == nil || time.tick_diff(conn.waited_since, victim.waited_since) > 0 {
			victim = conn
		}
	}

	return victim
}

// Starts conn's quiet clock (server_handshake_victim) the first time its
// handshake waits on the client without a complete TLS record.
server_handshake_waits :: proc(conn: ^Server_Connection) {
	s := conn.server
	sync.lock(&s._mutex)
	if !conn.waited {
		conn.waited = true
		conn.waited_since = rt.clock_tick()
	}

	sync.unlock(&s._mutex)
}

// Cancels victim's connection and hands its handshake slot to the caller's
// newcomer. The caller holds s._mutex, so the victim cannot retire meanwhile.
server_handshake_evict :: proc(s: ^Server, victim: ^Server_Connection) {
	// The slot changes hands, so the count stays: the newcomer releases it.
	victim.handshake = false
	_ = cancel(s._runtime, &victim.task)
}

// Gives an accepted socket a connection task, or closes it when the server is
// full, its peer's address has max_connections_per_address already, or the
// task cannot be made. held: its TLS handshake would pass max_handshakes with
// no handshake to evict, so the socket is left open for the caller to admit
// again once a slot is given back, and the next slot given back wakes the
// accept task.
server_admit :: proc(s: ^Server, socket: net.TCP_Socket) -> (held: bool) {
	per_address := s._config.max_connections_per_address
	peer: net.Address
	if per_address > 0 {
		endpoint, error := net.peer_endpoint(socket)

		if error != nil || endpoint.address == nil {
			// A peer whose address cannot be read cannot be counted: refused,
			// so the limit has no way around it.
			net.close(socket)
			return
		}

		peer = endpoint.address
	}

	// Before a handshake slot is reserved: shutting an idle connection down
	// does not free its buffers until its task runs, so a server already at
	// the stop line still refuses this socket.
	if !server_load_admit(s) {
		net.close(socket)
		return
	}

	_, secure := s._config.tls.?
	cap := s._config.max_handshakes
	sync.lock(&s._mutex)
	full := len(s._connections) >= s._max

	if !full && peer != nil {
		same := 0

		for conn in s._connections {
			if conn.peer == peer {
				same += 1
			}
		}

		full = same >= per_address
	}

	// Reserved before the connection exists, so two accepts cannot both pass
	// the last slot. Released if the connection is never started.
	handshake := false

	if !full && secure && cap != SERVER_HANDSHAKES_OFF {
		if s._handshakes >= cap {
			if victim := server_handshake_victim(s, rt.clock_tick()); victim != nil {
				server_handshake_evict(s, victim)
				handshake = true
			} else {
				s._held = true
				held = true
			}

		} else {
			s._handshakes += 1
			handshake = true
		}
	}

	sync.unlock(&s._mutex)
	if held {
		return true
	}

	if full {
		net.close(socket)
		return
	}

	conn, allocation := server_connection_take(s)

	if allocation != nil {
		if handshake {
			sync.lock(&s._mutex)
			s._handshakes -= 1
			sync.unlock(&s._mutex)
		}

		net.close(socket)
		return
	}

	conn.handshake = handshake
	conn.server = s
	conn.peer = peer
	conn.task = {
		data      = conn,
		resume    = server_connection_resume,
		on_cancel = server_connection_cancel,
		on_done   = server_connection_done,
	}

	retained, retain_error := signal_retain(s._signal)

	if retain_error != nil {
		net.close(socket)
		server_handshake_release(conn)
		server_connection_give(s, conn)
		return
	}

	conn.signal = retained
	if register(s._runtime, &conn.task) != nil {
		net.close(socket)
		signal_release(&conn.signal)
		server_handshake_release(conn)
		server_connection_give(s, conn)
		return
	}

	server_limit_send_buffer(socket)
	adopted, error := adopt(s._runtime, &conn.task, socket)

	if error != nil {
		// adopt closed the socket.
		_ = unregister(s._runtime, &conn.task)
		signal_release(&conn.signal)
		server_handshake_release(conn)
		server_connection_give(s, conn)
		return
	}

	conn.socket = adopted
	sync.lock(&s._mutex)
	_, appended := append(&s._connections, conn)
	sync.unlock(&s._mutex)
	if appended != nil {
		_ = close(adopted)
		_ = unregister(s._runtime, &conn.task)
		signal_release(&conn.signal)
		server_handshake_release(conn)
		server_connection_give(s, conn)
		return
	}

	_ = wake(s._runtime, &conn.task)

	return
}

// The accept task saw the shutdown (or lost its listener): it stops
// accepting and tells every connection and the HTTP/3 listener to finish.
server_drain :: proc(s: ^Server) {
	sync.atomic_store(&s._draining, true)
	if sync.atomic_load(&s._shutdown) {
		s._stop = { at = sync.atomic_load(&s._stop_at), epoch = sync.atomic_load(&s._stop_epoch) }
	}

	if s._listening {
		_ = close(s._listener)
		s._listening = false
	}

	server_close_parked(s)
	if s._h3_on {
		h3_server_shutdown(&s._h3, s._stop)
	}

	sync.lock(&s._mutex)
	for conn in s._connections {
		server_connection_shutdown(conn)
	}

	sync.unlock(&s._mutex)
}

// .Yield wins over .Waiting.
server_combine :: proc(a, b: Resume_Result) -> Resume_Result {
	if a == .Yield || b == .Yield {
		return .Yield
	}

	return .Waiting
}

// Whether a connection should finish instead of serving more: after
// server_shutdown, and after the accept task lost its listener and drained.
server_stopping :: proc(s: ^Server) -> bool {
	return sync.atomic_load(&s._shutdown) || sync.atomic_load(&s._draining)
}

// Frees what server_begin made; the connections are gone by now.
server_release :: proc(s: ^Server) {
	any_thread_close(&s._gate)
	if s._listening {
		_ = close(s._listener)
		s._listening = false
	}

	server_close_parked(s)
	if s._h3_on {
		h3_server_destroy(&s._h3)
		s._h3_on = false
	}

	if s._signal != {} {
		signal_detach(s._signal)
		signal_release(&s._signal)
	}

	delete(s._connections)
	server_memory_end(s)
	any_thread_zero(s, offset_of(Server, _gate))
}

// ---------------------------------------------------------------------------
// The connection tasks.

// Tells a serving connection to finish (from the accept task, under the
// server's mutex). A connection not serving yet sees the shutdown itself.
server_connection_shutdown :: proc(conn: ^Server_Connection) {
	if !sync.atomic_load(&conn.serving) {
		return
	}

	switch conn.protocol {
	case .HTTP1:
		h1_server_shutdown(&conn.h1, {})
	case .HTTP2:
		h2_server_shutdown(conn.h2, conn.server._stop)
	case .HTTP3:
	}
}

// The connection task's resume: serves, then publishes whether the
// connection is idle until its next resume (server_shed_idle).
server_connection_resume :: proc(data: rawptr) -> Resume_Result {
	conn := cast(^Server_Connection)data
	sync.atomic_store(&conn.idle, false)
	server_connection_unparked(conn)
	result := server_connection_serve(conn)

	if result != .Done {
		sync.atomic_store(&conn.idle, server_connection_idle(conn))
		server_connection_parked(conn, result)
	}

	return result
}

// The connection runs: a park while it held its unit of records ends, its
// time added to the unit's (server_records_tend).
server_connection_unparked :: proc(conn: ^Server_Connection) {
	at := sync.atomic_load(&conn.unit_parked_at)

	if at == 0 {
		return
	}

	now := i64(rt.clock_tick()._nsec)
	sync.atomic_add(&conn.unit_parked_for, max(now - at, 0))
	sync.atomic_store(&conn.unit_parked_at, 0)
}

// The connection's resume returned result: its unit goes back if every
// record of it is home, so a connection that waits on its handler, or on
// nothing, holds none; holding it still (a record in flight to or from its
// peer) and waiting on its peer, it parks with it from now; holding none,
// its unit's park time and progress start over. Its class for its next
// wait for a unit follows what it did: established once it completed a
// request or is in the middle of one.
server_connection_parked :: proc(conn: ^Server_Connection, result: Resume_Result) {
	tls_record_source_settle(&conn._records)
	conn._records.established = conn.exchanged || server_connection_in_exchange(conn)

	moved := server_connection_moved(conn)

	if !conn._records.unit_held {
		conn.unit_moved_from = moved
		sync.atomic_store(&conn.unit_parked_for, 0)
		sync.atomic_store(&conn.unit_moved, 0)
		return
	}

	sync.atomic_store(&conn.unit_moved, i64(moved - conn.unit_moved_from))
	if result == .Waiting && server_connection_on_peer(conn) {
		sync.atomic_store(&conn.unit_parked_at, i64(rt.clock_tick()._nsec))
	}
}

// Whether the connection is in the middle of an exchange: over HTTP/1.1 a
// request read and not yet answered whole, or a response partly written;
// over HTTP/2 a request open; a websocket session over HTTP/1.1.
server_connection_in_exchange :: proc(conn: ^Server_Connection) -> bool {
	#partial switch conn.phase {
	case .Serve_H1:
		return conn.active || conn.h1._out_at < conn.h1._out_used
	case .Serve_H2:
		return conn.h2 != nil && conn.h2._high > 0
	case .Serve_WS:
		return true
	}

	return false
}

// The record octets the connection's TLS stream moved so far.
server_connection_moved :: proc(conn: ^Server_Connection) -> int {
	t := conn.stream._tls

	if t == nil || t.server == nil {
		return 0
	}

	return tls_api.server_async_moved(t.server)
}

// Whether the connection waits on its peer: the rest of a record the peer
// began, octets the peer has yet to read, or, over HTTP/1.1, a request's
// head or body, over HTTP/2, the rest of a frame. Not a wait for the
// server's own records, nor for a handler.
server_connection_on_peer :: proc(conn: ^Server_Connection) -> bool {
	stream := &conn.stream
	t := stream._tls

	if t == nil || t.server == nil || stream_waits_for_records(stream) {
		return false
	}

	if tls_api.server_async_record_partial(t.server) || stream_tls_sending(stream) {
		return true
	}

	if t.write_started && !t.write_done {
		return true
	}

	#partial switch conn.phase {
	case .Serve_H1:
		return conn.h1._want_read || conn.h1._out_at < conn.h1._out_used
	case .Serve_H2:
		if conn.h2 == nil {
			return false
		}

		d := &conn.h2._driver

		return d.ingress_len > 0 || h2_driver_output_pending(d)
	}

	return false
}

server_connection_serve :: proc(conn: ^Server_Connection) -> Resume_Result {
	s := conn.server

	for {
		switch conn.phase {
		case .Begin:
			conn._load = { gauge = &s._gauge, backing = s._allocator }
			if options, secure := s._config.tls.?; secure {
				options.next_protos = s._alpn[:s._alpn_count]
				options.require_alpn = .HTTP1 not_in s._config.protocols
				pooled := tls_record_pooled(options.stream.allocator)

				if options.stream.allocator.procedure != nil {
					conn._load.backing = options.stream.allocator
				}

				options.stream.allocator = load_allocator(&conn._load)
				records: TLS_Records
				if pooled {
					records = tls_record_source_init(
						&conn._records,
						&s._records,
						conn._load.backing,
					)
					tls_record_source_waits(
						&conn._records,
						&records,
						s._runtime,
						&conn.task,
						server_connection_tls_control(conn),
					)
					conn._records.wait_begun = server_record_wait_begun
					conn._records.wait_admit = server_record_wait_admit
					conn._records.wait_begun_user = conn
					conn._records.settles = true
				}

				if error := accept_tls_begin_records(
					&conn.stream,
					&conn.task,
					conn.socket,
					options,
					records,
				);
				   error != nil {
					_ = close(conn.socket)
					conn.phase = .Finished
					return .Done
				}

				conn.phase = .Handshake
				continue
			}

			if error := accept_tcp(
				&conn.stream,
				&conn.task,
				conn.socket,
				{ allocator = load_allocator(&conn._load) },
			);
			   error != nil {
				_ = close(conn.socket)
				conn.phase = .Finished
				return .Done
			}

			conn.phase = .Choose
		case .Handshake:
			if error := stream_drive(&conn.stream); error != nil {
				server_handshake_release(conn)
				conn.phase = .Abort
				continue
			}

			error := accept_tls_finish(&conn.stream)

			if tls := conn.stream._tls;
			   tls != nil &&
			       tls.server != nil &&
			       tls_api.server_async_stats(tls.server).read_records > 0 {
				sync.atomic_store(&conn.hello, true)
			}

			if error == .Pending {
				if !sync.atomic_load(&conn.hello) {
					server_handshake_waits(conn)
				}

				result, failed := server_stream_wait(s._runtime, &conn.stream)

				if failed == nil {
					return result
				}

				error = failed
			}

			// The handshake is over, passed or not: the slot is for handshakes
			// in progress, not for the connection that follows.
			server_handshake_release(conn)
			if error != nil {
				conn.phase = .Abort
				continue
			}

			conn.phase = .Choose
		case .Choose:
			if server_stopping(s) {
				conn.phase = .Close
				continue
			}

			_, secure := s._config.tls.?

			if server_choose(s._config.protocols, secure, conn.stream.protocol) == .HTTP2 {
				if !server_connection_h2(conn) {
					conn.phase = .Close
					continue
				}

			} else {
				http1 := s._config.http1
				// The task stays on this worker, and with it the requests.
				http1.blocks = block_pools_current(&s._blocks)
				http1.buffers = block_pools_buffers(&s._blocks)
				if h1_server_begin(
					&conn.h1,
					&conn.task,
					&conn.stream,
					http1,
					server_h1_handler,
					conn,
				) != nil {
					conn.phase = .Close
					continue
				}

				conn.phase = .Serve_H1
			}

			conn.protocol = .HTTP2 if conn.phase == .Serve_H2 else .HTTP1
			sync.atomic_store(&conn.serving, true)
			// A shutdown that came while the connection began is seen here.
			if server_stopping(s) {
				if conn.phase == .Serve_H1 {
					h1_server_shutdown(&conn.h1, {})
				} else {
					h2_server_shutdown(
						conn.h2,
						{
							at = sync.atomic_load(&s._stop_at),
							epoch = sync.atomic_load(&s._stop_epoch),
						},
					)
				}
			}
		case .Serve_H1:
			result := h1_server_resume(&conn.h1)

			if result != .Done {
				return result
			}

			if conn.active && conn.request._ws != nil {
				if up, upgraded := h1_server_detach(&conn.h1); upgraded {
					if ws_session_bind(conn.request._ws, up) == nil {
						// The session copied the prefetched bytes and the
						// connection keeps the head the request's strings
						// borrow, which the handler reads until the session
						// ended (server_ws_end).
						_ = h1_server_release_buffers(&conn.h1)
						conn.phase = .Serve_WS
						continue
					}
				}
			}

			// A request the facade ended had its last call already (request_closed);
			// a 101 whose session could not be bound has it here.
			server_h1_abandon(conn)
			conn.phase = .Close
		case .Serve_WS:
			// A session never ends by itself: a shutdown closes it with 1001
			// (going away, RFC 6455 section 7.4.1), here on the task that
			// drives it, and it ends as a clean close or at its close timeout.
			if server_stopping(s) && !conn.going_away {
				conn.going_away = true
				_ = ws_session_close(conn.request._ws, 1001, "server shutdown")
			}

			// The session drives the Stream and closes it.
			result := ws_session_resume(conn.request._ws)

			if result != .Done {
				return result
			}

			server_ws_end(conn)
			conn.phase = .Quiesce
		case .Serve_H2:
			// .Done comes once the Stream is closed and quiescent.
			return h2_server_resume(conn.h2)
		case .Close:
			if conn.closing == {} {
				conn.closing = deadline_after(s._runtime, SERVER_CLOSE_TIMEOUT)
			}

			// A response sent before the request body ended (a 413 to an
			// upload) leaves the client sending: stream_close reads out what
			// still comes, so the close does not reset the connection and
			// cost the client the response.
			error := stream_close(&conn.stream, conn.closing)

			if error == .Pending {
				result, failed := server_stream_wait(s._runtime, &conn.stream)

				if failed == nil {
					return result
				}

				// The close cannot be waited for: abort it.
				conn.phase = .Abort
				continue
			}

			conn.phase = .Quiesce
		case .Abort:
			stream_abort(&conn.stream)
			conn.aborted = true
			conn.phase = .Quiesce
		case .Quiesce:
			if result := stream_teardown(&conn.stream); result != .Done {
				return result
			}

			conn.phase = .Finished
		case .Finished:
			return .Done
		}
	}
}

// Begins HTTP/2 on the connection under the server scope: the facade opens
// the connection's child with connection_limits itself.
server_connection_h2 :: proc(conn: ^Server_Connection) -> bool {
	s := conn.server
	config := s._config.http2
	config.scope = s._config.scope
	config.connection_limits = s._config.connection_limits
	backing := config.allocator

	if backing.procedure == nil {
		backing = s._allocator
	}

	// A managed scope already counts these bytes in used.bytes. Counting them
	// on the gauge as well would shed on one connection twice.
	if budget.managed(s._config.scope) {
		config.allocator = backing
	} else {
		conn._load.gauge = &s._gauge
		conn._load.backing = backing
		config.allocator = load_allocator(&conn._load)
	}

	conn.h2 = server_connection_h2_record(conn)
	if conn.h2 == nil {
		return false
	}

	if h2_server_begin(conn.h2, &conn.task, &conn.stream, config, server_h2_handler, conn) != nil {
		return false
	}

	conn.phase = .Serve_H2

	return true
}

server_connection_cancel :: proc(data: rawptr) -> Resume_Result {
	conn := cast(^Server_Connection)data
	sync.atomic_store(&conn.idle, false)
	// Running now, and not parked again before its resume publishes it.
	sync.atomic_store(&conn.unit_parked_at, 0)

	switch conn.phase {
	case .Begin:
		_ = close(conn.socket)
		conn.phase = .Finished
		return .Done
	case .Finished:
		return .Done
	case .Serve_H2:
		return h2_server_cancel(conn.h2)
	case .Serve_H1:
		// The facade calls the handler once more (request_closed) and aborts
		// the Stream.
		conn.aborted = true
		return h1_server_cancel(&conn.h1)
	case .Serve_WS:
		if result := ws_session_cancel(conn.request._ws); result != .Done {
			return result
		}

		server_h1_abandon(conn)
	case .Handshake, .Choose, .Close, .Abort, .Quiesce:
	}

	if !conn.aborted {
		conn.aborted = true
		stream_abort(&conn.stream)
	}

	conn.phase = .Quiesce

	return stream_teardown(&conn.stream)
}

// Releases the connection and wakes the accept task, which may be waiting for
// the last connection to retire.
server_connection_done :: proc(data: rawptr) {
	conn := cast(^Server_Connection)data
	s := conn.server
	sync.atomic_store(&conn.idle, false)
	server_h2_release_records(conn)
	if conn.h2 != nil {
		h2_server_destroy(conn.h2)
	}

	h1_server_destroy(&conn.h1)
	if conn.deferred_begun {
		deferred_destroy(&conn.deferred)
		conn.deferred_begun = false
	}

	stream_destroy(&conn.stream)
	tls_record_source_end(&conn._records)
	signal := conn.signal
	server_handshake_release(conn)

	sync.lock(&s._mutex)
	for item, i in s._connections {
		if item == conn {
			unordered_remove(&s._connections, i)
			break
		}
	}

	// Under the mutex, which the server's release takes to see no
	// connection left: the pool is still there for the slot, and the slot
	// goes back only once no list holds it.
	server_connection_give(s, conn)
	sync.unlock(&s._mutex)
	// The server may be gone from here on: only locals.
	_ = signal_wake(signal)
	signal_release(&signal)
}

// Arms the wait of a Stream that is handshaking or closing. A wait that cannot
// be armed is returned as the error: the caller aborts the connection, whose
// teardown (stream_teardown) ends at once on a Stream it cannot wait on, so a
// failed wait never turns into a loop.
server_stream_wait :: proc(r: ^Runtime, stream: ^Stream) -> (Resume_Result, Error) {
	error := stream_wait(stream, false, false, {})

	switch error {
	case .Pending:
		return .Waiting, {}
	case nil:
		return .Yield, {}
	}

	return .Done, error
}

// ---------------------------------------------------------------------------
// The per-protocol handlers, adapted to Handler.

// HTTP/1.1. The adapter holds the facade's handler (.Waiting) until the
// response exchange ended, then marks the record closed (reset unless it
// completed) and calls the handler once more. When the connection ends first,
// the facade's last call (request.closed) closes and resets the record.
server_h1_handler :: proc(c: ^H1_Server, request: ^H1_Request, user: rawptr) -> Resume_Result {
	conn := cast(^Server_Connection)user
	s := conn.server
	rec := &conn.request

	if request.closed {
		server_h1_abandon(conn)
		return .Done
	}

	if !conn.active {
		conn.active = true
		rec^ = {
			_via    = Server_H1{ c, request },
			_server = s,
			_owner  = conn,
			_peer   = stream_peer_identity(&conn.stream),
		}
	}

	if !rec._closed && rec._inline && c._response_done {
		rec._closed = true
	}

	if !rec._closed && rec._exchange != nil {
		#partial switch rec._exchange.state {
		case .Complete:
			rec._closed = true
		case .Cancelled, .Failed:
			// The handler cancelled or failed its own response.
			rec._closed, rec._reset = true, true
			rec._reason = .Host_Cancelled
		}
	}

	result := server_call(s, rec)

	if result == .Done {
		if !request_closed(rec) && rec._exchange != nil && !rec._owned {
			// The handler abandoned its answer and may have freed x with it.
			_ = h1_respond_abandon(c)
		}

		server_h1_end(conn)
	}

	return result
}

// Calls the handler, unless it finished after an answer the server owns: then
// the request is held (.Waiting) until it closes (.Done).
server_call :: proc(s: ^Server, rec: ^Server_Request) -> Resume_Result {
	if rec._finished {
		return .Done if request_closed(rec) else .Waiting
	}

	result := server_handler_run(s, rec)

	if result == .Done && rec._owned && !request_closed(rec) {
		rec._finished = true
		return .Waiting
	}

	return result
}

// Runs the handler with the server's coding limit as this thread's
// coding_server_limit, so the codecs it creates with a nil limit count
// against Server_Config.max_encoders.
server_handler_run :: proc(s: ^Server, rec: ^Server_Request) -> Resume_Result {
	outer := coding_server_limit
	coding_server_limit = request_coding_limit(rec)
	defer coding_server_limit = outer

	return s._handler(rec, cast(^Server_Response)rec, s._user)
}

// Releases the answer the server owns, if any.
server_answer_release :: proc(rec: ^Server_Request) {
	// The record ends: a session the handler kept forgets the connection,
	// over every protocol.
	server_ws_orphan(rec)
	if rec._owned {
		exchange_destroy(&rec._answer)
		rec._owned = false
	}
}

// The connection ended with a request in progress: its handler runs once more
// with the request closed and reset. Nothing when no request is in progress.
server_h1_abandon :: proc(conn: ^Server_Connection) {
	if !conn.active {
		return
	}

	s := conn.server
	rec := &conn.request
	rec._closed, rec._reset = true, true
	if ws_session_valid(rec._ws) {
		// A session that was never bound outlives the record it would write to.
		rec._ws._end_copy = nil
	}

	server_ws_orphan(rec)

	if rec._reason == nil {
		// The connection ended under the request: its Error, else a cancel.
		ended := conn.h1._error
		rec._reason = ended if ended != nil else .Host_Cancelled
	}

	_ = server_call(s, rec)
	server_h1_end(conn)
}

// The websocket session over an HTTP/1.1 connection ended: the handler runs
// once more with the request closed (reset unless the close was clean).
server_ws_end :: proc(conn: ^Server_Connection) {
	s := conn.server
	rec := &conn.request
	rec._closed, rec._reset = true, !rec._ws_end.clean
	if !rec._ws_end.clean {
		rec._reason = ws_end_error(rec._ws_end)
	}

	if ws_session_valid(rec._ws) {
		rec._ws._end_copy = nil
	}

	server_ws_orphan(rec)
	_ = server_handler_run(s, rec)
	server_h1_end(conn)
}

// The record's session forgets its connection, whose slot or driver goes
// once the handler is done: before HTTP/1.1's last handler run, and as any
// record ends (server_answer_release), over every protocol. A session the
// handler keeps (it never calls ws_session_destroy) then touches only its
// own storage when destroyed late. One the handler destroyed cleared the
// record's reference itself (WS_Session._owner_ref), so it is never read.
server_ws_orphan :: proc(rec: ^Server_Request) {
	if ws_session_valid(rec._ws) {
		ws_session_orphan(rec._ws)
	}

	rec._ws = nil
}

server_h1_end :: proc(conn: ^Server_Connection) {
	conn.active = false
	conn.exchanged = true
	server_answer_release(&conn.request)
	conn.request = {}
	if conn.deferred_begun {
		deferred_destroy(&conn.deferred)
		conn.deferred_begun = false
	}
}

// HTTP/2: one record per request, in request.user, freed when the handler
// returns .Done.
server_h2_handler :: proc(h2: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result {
	conn := cast(^Server_Connection)user
	s := conn.server
	rec := cast(^Server_Request)request.user

	if rec == nil {
		made := server_request_take(s)

		if made == nil {
			// Abandoned: the stream is reset.
			return .Done
		}

		made^ = {
			_via    = Server_H2{ h2, request },
			_server = s,
			_pool   = made._pool,
			_peer   = stream_peer_identity(&conn.stream),
		}

		rec = made
		request.user = rec
	}

	result := server_call(s, rec)

	if result == .Done {
		request.user = nil
		server_answer_release(rec)
		server_request_give(s, rec)
		conn.exchanged = true
	}

	return result
}

// A zeroed request record for HTTP/2 or HTTP/3: a slot of the calling
// worker's server.request shard, or from the server's allocator for a
// server built by hand or a thread that is no worker; nil when the pool has
// none (plan 148, 4.4: the request is abandoned and its stream reset) or the
// allocator refused it. Its fields are the caller's to set; _pool is kept
// for the give.
server_request_take :: proc(s: ^Server) -> ^Server_Request {
	pools := s._records_pools.requests.pools
	worker := int(rt.current_worker())

	if pools == nil || worker < 1 || worker > len(pools) {
		rec, allocation := new(Server_Request, s._allocator)

		return nil if allocation != nil else rec
	}

	pool := &pools[worker - 1]
	slot, taken := budget.block_take(pool)

	if taken != nil {
		return nil
	}

	rec := cast(^Server_Request)slot
	mem.zero_item(rec)
	rec._pool = pool
	return rec
}

// Gives a request record back, from any thread: to the shard it came from.
server_request_give :: proc(s: ^Server, rec: ^Server_Request) {
	if rec._pool == nil {
		free(rec, s._allocator)
		return
	}

	budget.block_give(rec._pool, cast([^]u8)rec)
}

// The records of HTTP/2 requests whose handler never returned .Done (a cancel
// makes its closing call final): given back before h2_server_destroy, which
// releases the request scopes their answers come from.
server_h2_release_records :: proc(conn: ^Server_Connection) {
	if conn.h2 == nil || conn.h2._self != conn.h2 {
		return
	}

	for st in conn.h2._requests {
		if st == nil || st.request.user == nil {
			continue
		}

		rec := cast(^Server_Request)st.request.user
		server_answer_release(rec)
		server_request_give(conn.server, rec)
		st.request.user = nil
	}
}

// HTTP/3, on the accept task: as HTTP/2. h3_server_stop's closing call is the
// last (it sets _stopped first and frees the records whatever the handler
// returns), so the record goes with it.
server_h3_handler :: proc(l: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result {
	s := cast(^Server)user
	rec := cast(^Server_Request)request.user

	// The request lives in its record's arena, freed with the record once
	// the handler is done.
	if rec == nil {
		made, allocation := new(Server_Request, h3_request_allocator(request))

		if allocation != nil {
			return .Done
		}

		made^ = {
			_via    = Server_H3{ l, request },
			_server = s,
		}

		rec = made
		request.user = rec
	}

	result := server_call(s, rec)

	if result == .Done || (request.closed && l._stopped) {
		request.user = nil
		server_answer_release(rec)
		free(rec, h3_request_allocator(request))
	}

	return result
}

server_request_headers :: proc(r: ^Server_Request) -> []HTTP_Header {
	if r == nil {
		return nil
	}

	switch via in r._via {
	case Server_H1:
		return via.request.headers
	case Server_H2:
		return via.request.headers
	case Server_H3:
		return via.request.headers
	}

	return nil
}
