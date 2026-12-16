package http3

import "base:intrinsics"
import "base:runtime"
import "core:crypto"
import "shared:async/tls"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "core:time"
import "core:mem"
import "shared:async/budget"
import "shared:async/http"

// QUIC v1 HTTP/3 server. Early data requires explicit ticket and replay policies.
// The handshake call sequence matches core/net/quic/interop. HTTP/3 bytes
// are produced and consumed only by this package's codec.

CURL_BODY :: "okami-h3"

// Borrowed return: the string is sent as the response body and must stay
// valid until that response has been written, which takes several steps.
Path_Handler :: #type proc(path: string, user: rawptr) -> string

LIVE_CAP :: 64 * 1024 + 1024
LIVE_PN_LEN :: 2
LIVE_SCID_LEN :: 16
// Request streams a peer may have open at once (initial_max_streams_bidi):
// Live_Config.max_request_streams, REQUEST_STREAMS by default, at most
// MAX_REQUEST_STREAMS. RFC 9114 section 6.1: "at least 100 request streams
// SHOULD be permitted at a time".
REQUEST_STREAMS :: 100
MAX_REQUEST_STREAMS :: 128
// Unidirectional streams a peer may have open at once
// (initial_max_streams_uni): its control and QPACK streams and some to spare.
PEER_UNI_STREAMS :: 16
// One slot for every stream the peer may have open at the largest
// max_request_streams. quic.CONNECTION_STREAMS holds them and this
// endpoint's three unidirectional streams.
LIVE_STREAMS :: MAX_REQUEST_STREAMS + PEER_UNI_STREAMS
#assert(LIVE_STREAMS + 3 <= quic.CONNECTION_STREAMS)
// The request stream limit advertised by default (REQUEST_STREAMS).
SERVER_REQUEST_STREAM_LIMIT :: u64(REQUEST_STREAMS)
// Flow-control windows this endpoint advertises and adopts with.
RECEIVE_STREAM_WINDOW :: 256 * 1024
RECEIVE_CONNECTION_WINDOW :: 4 * 1024 * 1024
// Bytes one stream may hold unacknowledged when sending.
SEND_STREAM_WINDOW :: 256 * 1024
LIVE_STREAM_BUF :: 8192
// The stream-to-slot table (Live.slot_index): open addressing, at most half
// full.
LIVE_SLOT_INDEX :: 2 * LIVE_STREAMS
LIVE_OUT :: 1024
// The most octets of transport parameters this server takes from a client
// (RFC 9000 section 18): more is refused with TRANSPORT_PARAMETER_ERROR
// (.Limit). They are parsed where TLS delivers them, and only integers and
// flags are kept, so none is copied.
PEER_TRANSPORT_PARAMETERS_MAX :: 1024

Live_Level :: enum {
	Initial,
	Handshake,
	Application,
}

Ack_Window :: struct {
	base: u64,
	bits: u64,
	have: bool,
}

Out_Stream :: struct {
	id:       u64,
	data:     [LIVE_OUT]u8,
	n:        int,
	sent:     int,
	fin:      bool,
	fin_sent: bool,
	max_off:  u64,
}

// A stream in use and its slot in Live.in_pages, counted from one; zero is
// an empty entry.
Live_Slot_Entry :: struct {
	id:   u64,
	slot: u16,
}

In_Stream :: struct {
	// The request's deadline (request.deadline, the handler's view of it) on
	// the monotonic clock of transport_now_us, which the passes and the due
	// times read: a step of the wall clock does not move it.
	deadline_us:                                    i64,
	phase:                                          Request_Phase,
	phase_until, handler_until:                     i64,
	frame_kind, frame_remaining:                    u64,
	frame_active:                                   bool,
	early_policy_checked:                           bool,
	early_authorized:                               bool,
	// A request stream's request block (live_request_block), nil until it
	// first needs it and once given back, and how much of each part its
	// request wrote, which live_request_block_give wipes.
	block:                                          [^]u8,
	buf_used, fields_used:                          int,
	storage_used, wire_used:                        int,
	// Trailer storage, taken from the connection's allocator when trailers
	// arrive and returned when the slot is reused or the connection closes
	// (live_slot_free).
	request_trailers:                               []Field,
	trailer_storage:                                []u8,
	response_trailers_sent:                         bool,
	extended:                                       bool,
	// Tunnel state of an extended CONNECT stream; nil for every other stream.
	connect:                                        ^Connect_Stream,
	connect_backpressure:                           bool,
	qpack_waiting:                                  bool,
	cancel_pending:                                 bool,
	used:                                           bool,
	id:                                             u64,
	request:                                        Server_Request,
	request_fields:                                 []Field,
	request_storage:                                []u8,
	// Final status of a request refused before it reached the handler.
	refused:                                        int,
	request_body:                                   [dynamic]u8,
	response:                                       Server_Response,
	dispatched, ready, released, sent, stream_done: bool,
	// The request is complete but on_request has not been invoked for it
	// yet: it is owed no release until it has been.
	unhandled:                                      bool,
	response_wire:                                  []u8,
	response_n, response_at, body_at:               int,
	// The 100 (Continue) head of a request with expect: 100-continue, sent
	// ahead of the response (RFC 9110 section 10.1.1): its frame and how much
	// of it the stream took.
	interim:                                        [16]u8,
	interim_n, interim_at:                          int,
	// The minimum-progress rule (response_min_rate): the transport refused
	// part of the response on this pass, and has since the response first
	// waited; its account (http.Rate_Account, ticked on transport_now in
	// nanoseconds) and the octets the transport took since its last tick.
	rate_blocked, rate_started:                     bool,
	rate:                                           http.Rate_Account,
	rate_octets:                                    i64,
	// A released response's tail is measured (rate_tail), by the octets the
	// transport still held at the last sample (rate_held).
	rate_tail:                                      bool,
	rate_held:                                      i64,
	buf:                                            []u8,
	contig:                                         int,
	fin:                                            bool,
	final:                                          int,
	parsed:                                         int,
	opened:                                         bool,
	discard:                                        bool,
	class:                                          Stream_Class,
	msg:                                            Stream,
}

// Caller owns the certificates for the listener lifetime. No implicit identity or bind.
Live_Config :: struct {
	request_phases:          Request_Phase_Policy,
	idle:                    Idle_Config,
	handshake_timeout:       time.Duration,
	max_connections:         int,
	early_request_policy:    proc(_: rawptr, _: ^Server_Request) -> bool,
	early_request_data:      rawptr,
	reset:                   ^quic.Reset_Secrets,
	enable_connect_protocol: bool,
	// Never send 100 (Continue). The zero value queues it as soon as the head
	// of a request that carries expect: 100-continue is decoded (the handler
	// sees the request once its body is whole), and drops it when the body
	// or a response came before any of it was written.
	no_continue:             bool,
	tickets:                 ^tls.Server_Ticket_Config,
	ecn:                     bool,
	client_auth:             ^tls.Client_Auth_Config,
	qpack:                   Qpack_Config,
	retry:                   ^quic.Retry_Tokens,
	endpoint:                net.Endpoint,
	// The certificates to serve and the callback choosing among them, as
	// tls.Server_Async_Config's: one of the two is required.
	certificates:            []^tls.Certificate,
	get_certificate:         tls.Get_Certificate,
	get_certificate_user:    rawptr,
	on_request:              Request_Handler,
	on_request_user:         rawptr,
	on_request_release:      Request_Release,
	// The largest request body; a request that declares or sends more is
	// answered 413 without its handler. Zero is 64 KiB.
	max_request_body:        int,
	// How long a request may take, from its first octet until its handler
	// answered. A request past it, whether the peer never finished it or its
	// handler is still pending, is reset alone (H3_REQUEST_CANCELLED) and
	// released; the connection and its other requests go on. With
	// request_phases on, each phase's budget bounds the request instead, the
	// same way.
	request_timeout:         time.Duration,
	// Bounds of one request's field section: how many fields, and how many
	// octets of names and values together. Zero selects REQUEST_FIELDS and
	// REQUEST_FIELD_BYTES. A request over either is answered 431 on its own
	// stream. SETTINGS_MAX_FIELD_SECTION_SIZE is derived from both.
	max_request_fields:      int,
	max_request_field_bytes: int,
	// Request streams the peer may have open at once, advertised as
	// initial_max_streams_bidi and raised as they close. Zero is
	// REQUEST_STREAMS; at most MAX_REQUEST_STREAMS.
	max_request_streams:     int,
	// Server only. The pool the listener's request streams take their
	// storage from (plan 148): a block of request_block_bytes a request,
	// holding its receive buffer, field table and octets and response wire
	// (Request_Block_Layout), taken when the stream first needs it and given
	// back when its slot is reused. A request that finds the pool empty is
	// refused unprocessed with H3_REQUEST_REJECTED. Its blocks must be at
	// least request_block_bytes, and only the thread that steps the listener
	// takes from it (budget.Block_Pool). The unified server gives each
	// listener its worker's shard of its memory plan's h3.request pool. Nil
	// (a listener without a memory plan): each request takes its block from
	// the listener's allocator and frees it after.
	request_pool:            ^budget.Block_Pool,
	// Server only. The pool a connection takes the pages of its stream slots
	// past its first from (Live.in_pages), as request_pool: blocks of at
	// least SLOT_PAGE_BYTES, taken when a stream needs a slot on a page not
	// held and given back once none of its slots is in use. A request that
	// finds it empty is refused unprocessed. Nil: from the listener's
	// allocator.
	page_pool:               ^budget.Block_Pool,
	// Server only. Connections one address may hold at once; zero is no limit.
	// Without retry, every Initial counts, so spoofed Initials can hold an
	// address until their handshakes time out. With retry, an address at its
	// limit is challenged, and a newcomer that returns the token replaces the
	// address's stalest handshake that never validated it; it is refused when
	// every held connection has.
	max_connections_per_address: int,
	// Server only. With retry set: zero challenges every new connection
	// with a Retry; a positive value admits connections directly while fewer
	// than that many are held and challenges once the table is that full, so
	// the round trip is paid only under pressure. A full table challenges
	// either way. Without retry the listener keeps a Retry token key of its
	// own (random, made by listener_listen, never shared) and challenges new
	// connections under pressure only: while its table is full, or while
	// handshakes that never proved their address hold more than half of it,
	// so spoofed Initials cannot fill it. A negative value turns that off (no
	// Retry at all); with retry set a negative value is refused.
	retry_above:             int,
	// Server only. The UDP receive buffer the listener asks its socket for,
	// in bytes: a burst of handshakes arriving while the listener is busy
	// waits there, and what does not fit is dropped (Linux's default is about
	// 208 KiB). Zero is LISTENER_RECEIVE_BUFFER; LISTENER_RECEIVE_BUFFER_OFF
	// leaves the system's default; any other negative value, or one over
	// LISTENER_RECEIVE_BUFFER_MAX, is refused. The request is best effort: the
	// system caps it (net.core.rmem_max on Linux), and a refusal is no error.
	receive_buffer_bytes:    int,
	// How long an established connection may hold no open request before it
	// is closed: GOAWAY, then CONNECTION_CLOSE with H3_NO_ERROR once nothing
	// is in flight (one the peer still holds at twice the limit is closed at
	// once). QUIC PINGs and other frames that open no request do not count,
	// so a peer cannot keep a quiet connection, and its slot, past it; QUIC's
	// idle timeout (idle) still applies as negotiated, and is all that ends a
	// connection with an open request. Zero is the idle timeout (none when
	// idle is disabled); negative turns it off. Server: a full table also
	// gives up its quietest connection with no open request to a newcomer
	// that proved its address, before this limit.
	request_idle_timeout:    time.Duration,
	// How long an established connection takes new requests from its
	// admission, as Envoy's max_connection_duration: past it GOAWAY goes out
	// once, the requests in flight finish under their own limits, and the
	// connection closes with H3_NO_ERROR once nothing is in flight. Zero is
	// off; negative is invalid.
	max_connection_duration: time.Duration,
	// The minimum-progress rule for responses: a response the peer takes at
	// less than response_min_rate octets a second on average, once measured
	// for response_rate_grace, is reset with H3_REQUEST_CANCELLED and its slot
	// and buffers freed. Only time when the response has octets to send and
	// the transport refuses them (the peer's flow control, or data the path
	// has not delivered and acknowledged yet) is measured, and only octets
	// taken after the response first waited so are counted: a handler with
	// nothing ready is never the slow side, and what fits the transport's
	// buffers at once proves nothing about the peer. Tunnels (extended
	// CONNECT) are exempt: their traffic is the application's. A request may
	// set its own rate (Server_Request.response_min_rate). Zero is
	// RESPONSE_MIN_RATE and RESPONSE_RATE_GRACE; a negative response_min_rate
	// turns the rule off.
	response_min_rate:       int,
	response_rate_grace:     time.Duration,
	// The per-connection budget of peer-provoked work that serves no
	// request: a request stream the peer resets or asks to stop before its
	// response is done, and a request turned away because every slot is
	// taken, each cost a token. unproductive_frames is the burst, refilled
	// at unproductive_refill tokens a second; a connection that exhausts it
	// is closed with H3_EXCESSIVE_LOAD (Rapid Reset, CVE-2023-44487: a reset
	// frees a stream at once, so without it one connection can start
	// handlers without bound). Zero is UNPRODUCTIVE_FRAMES and
	// UNPRODUCTIVE_REFILL; a negative unproductive_frames turns the budget
	// off. unproductive_refill is at most MAX_UNPRODUCTIVE_REFILL.
	unproductive_frames:     int,
	unproductive_refill:     int,
	// Nil admits every new connection and releases nothing. The unified server
	// sets these so an unfinished handshake shares its handshake cap and a
	// server past its memory limit refuses the Initial. When admit returns
	// true, release is called once: the handshake completed, or the connection
	// was closed first.
	handshake_admit:         proc(user: rawptr) -> bool,
	handshake_release:       proc(user: rawptr),
	handshake_user:          rawptr,
	// Server only. Whether the application marks each connection whose
	// requests it changes between steps (listener_mark, listener_mark_all):
	// an answer, tunnel octets read or written, a handler that finished, a
	// response body that grew after its stream answered .Pending. With it,
	// server_service passes by a connection that holds open requests while
	// nothing can make it act: no datagram since it was last serviced, no
	// timer of it due and no mark. Without it such a connection is serviced
	// on every step, for an application that waits to be polled there (a
	// Request_Handler or Response_Stream that answers .Pending).
	marks_changes:           bool,
}

// The minimum-progress rule for responses (Live_Config.response_min_rate,
// response_rate_grace): the HTTP/2 server's request-body defaults, 500 octets
// a second after 20 seconds.
RESPONSE_MIN_RATE :: 500
RESPONSE_RATE_GRACE :: 20 * time.Second
// The glitch budget (Live_Config.unproductive_frames, unproductive_refill):
// the HTTP/2 server's, 200 tokens refilled at 50 a second.
UNPRODUCTIVE_FRAMES :: 200
UNPRODUCTIVE_REFILL :: 50
// The largest unproductive_refill live_config_valid accepts: a million
// tokens a second, far past any useful budget, so the refill arithmetic
// cannot overflow.
MAX_UNPRODUCTIVE_REFILL :: 1_000_000

// First wait before a validated peer's handshake flight is sent again, and
// its ceiling, in milliseconds.
// How long a handshake with a proven address must have been quiet before a
// full table gives it up for a newcomer.
LISTENER_EVICT_QUIET :: time.Second
LIVE_FLIGHT_PTO :: 1000
LIVE_FLIGHT_PTO_MAX :: 8000
REQUEST_FIELDS :: 128
REQUEST_FIELD_BYTES :: 16 * 1024
MAX_REQUEST_FIELDS :: 128
MAX_REQUEST_FIELD_BYTES :: 48 * 1024
// The trailer section this endpoint sends at most; a received one is
// bounded as the head it follows.
TRAILER_FIELDS :: 32
TRAILER_FIELD_BYTES :: 4096
RESPONSE_WIRE :: 8192
// The Retry tokens of a listener without retry (retry_above) live this many
// seconds: a token comes back one round trip after it was issued.
LISTENER_RETRY_MAX_AGE :: i64(10)

// A Live_Config with every field at its documented default: a 30 s idle
// timeout, handshake and request budgets, LISTENER_CONNECTIONS connections,
// REQUEST_FIELDS fields of REQUEST_FIELD_BYTES octets per request and
// REQUEST_STREAMS request streams at once. endpoint and
// certificates are unset: a listener needs both.
listener_config_default :: proc() -> Live_Config {
	return {
		idle = { timeout = 30 * time.Second },
		handshake_timeout = 30 * time.Second,
		request_timeout = 30 * time.Second,
		max_connections = LISTENER_CONNECTIONS,
		max_request_fields = REQUEST_FIELDS,
		max_request_field_bytes = REQUEST_FIELD_BYTES,
		max_request_streams = REQUEST_STREAMS,
	}
}

// Whether config names a certificate to serve: a callback, or a list without nil.
live_certificates_valid :: proc(config: Live_Config) -> bool {
	for cert in config.certificates {
		if cert == nil {
			return false
		}
	}

	return len(config.certificates) > 0 || config.get_certificate != nil
}

// Whether listener_listen and live_prepare accept config: certificates set,
// every bound and policy in range. Whether a socket is already bound is not
// part of the configuration and is not checked here.
live_config_valid :: proc(config: Live_Config) -> bool {
	return(
		request_phases_valid(config.request_phases) &&
		request_field_limits_valid(config) &&
		config.max_request_streams >= 0 &&
		config.max_request_streams <= MAX_REQUEST_STREAMS &&
		request_pool_valid(config) &&
		config.max_connections >= 0 &&
		config.max_connections <= MAX_LISTENER_CONNECTIONS &&
		config.max_connections_per_address >= 0 &&
		(config.retry_above >= 0 || config.retry == nil) &&
		config.response_rate_grace >= 0 &&
		config.max_connection_duration >= 0 &&
		config.unproductive_refill >= 0 &&
		config.unproductive_refill <= MAX_UNPRODUCTIVE_REFILL &&
		receive_buffer_valid(config.receive_buffer_bytes) &&
		idle_config_valid(config.idle) &&
		config.handshake_timeout >= 0 &&
		config.endpoint.port >= 0 &&
		config.endpoint.port <= 65535 &&
		live_certificates_valid(config) &&
		reset_config_valid(config.reset, config.retry) &&
		live_early_policy_valid(config.tickets, config.early_request_policy) &&
		tls.client_auth_config_valid(config.client_auth) &&
		qpack_config_valid(config.qpack) \
	)
}

// The pools given to the listener hold blocks a request's storage, and a
// page of slots, fit in.
request_pool_valid :: proc(config: Live_Config) -> bool {
	if config.request_pool != nil && config.request_pool.block_bytes < request_block_bytes(config) {
		return false
	}

	return config.page_pool == nil || config.page_pool.block_bytes >= SLOT_PAGE_BYTES
}

request_field_limits_valid :: proc(config: Live_Config) -> bool {
	return(
		config.max_request_fields >= 0 &&
		config.max_request_fields <= MAX_REQUEST_FIELDS &&
		config.max_request_field_bytes >= 0 &&
		config.max_request_field_bytes <= MAX_REQUEST_FIELD_BYTES
	)
}

// The request streams the peer may have open at once (max_request_streams).
request_stream_limit :: proc(config: Live_Config) -> int {
	return config.max_request_streams if config.max_request_streams > 0 else REQUEST_STREAMS
}

request_field_limit :: proc(config: Live_Config) -> int {
	return config.max_request_fields if config.max_request_fields > 0 else REQUEST_FIELDS
}

request_field_bytes :: proc(config: Live_Config) -> int {
	return config.max_request_field_bytes if config.max_request_field_bytes > 0 else
		REQUEST_FIELD_BYTES
}

// The advertised SETTINGS_MAX_FIELD_SECTION_SIZE. RFC 9114 section 4.2.2
// counts each field as its name, its value and 32 octets, so every section
// within both configured bounds is within this size.
request_section_size :: proc(config: Live_Config) -> u64 {
	return u64(request_field_bytes(config)) + 32 * u64(request_field_limit(config))
}

// One stream's reassembly buffer. A HEADERS frame is decoded whole, so the
// buffer holds the largest encoded section the bounds allow: QPACK spends at
// most a few octets of prefix on each name and value.
stream_buffer_size :: proc(config: Live_Config) -> int {
	return max(LIVE_STREAM_BUF, request_field_bytes(config) + 16 * request_field_limit(config) + 64)
}

live_allocator :: proc(state: ^Live) -> mem.Allocator {
	if state.allocator.procedure == nil {
		state.allocator = context.allocator
	}

	return state.allocator
}

// One request stream's storage (plan 148: reserved at startup, refused at
// exhaustion): its receive buffer, its field table and octets, and its
// response's wire, in one block of the listener's request pool
// (Live_Config.request_pool). The stream takes the block when it first needs
// any of them and gives it back when its slot is reused, so a busy
// connection's requests allocate nothing and zero nothing. Each part is
// written before it is read; what a request wrote is wiped when it gives the
// block back (live_request_block_give), and only that.
Request_Block_Layout :: struct {
	buf, fields, storage, wire: int,
	bytes:                      int,
}

// Where each part of a request block of config lies, each aligned to
// budget.BLOCK_ALIGNMENT, and the block's bytes: a whole number of
// alignments, as a fixed pool's stride must be.
request_block_layout :: proc(config: Live_Config) -> Request_Block_Layout {
	align :: budget.BLOCK_ALIGNMENT
	layout: Request_Block_Layout
	at := 0
	layout.buf = at
	at += mem.align_forward_int(stream_buffer_size(config), align)
	layout.fields = at
	at += mem.align_forward_int(request_field_limit(config) * size_of(Field), align)
	layout.storage = at
	at += mem.align_forward_int(request_field_bytes(config), align)
	layout.wire = at
	at += mem.align_forward_int(RESPONSE_WIRE, align)
	layout.bytes = at

	assert(layout.bytes % align == 0)
	assert(layout.wire + RESPONSE_WIRE <= layout.bytes)
	return layout
}

// The stride of a request pool for config.
request_block_bytes :: proc(config: Live_Config) -> int {
	return request_block_layout(config).bytes
}

// Takes the request block of a request stream's slot, when it has none, and
// points its buffer, field table and octets and response wire into it:
// from the request pool (Live_Config.request_pool), or without one from the
// connection's allocator. False when the pool is empty or the allocator
// refused: the request is refused unprocessed.
live_request_block :: proc(state: ^Live, slot: ^In_Stream) -> bool {
	if slot.block != nil {
		return true
	}

	assert(slot.id & 3 == 0)
	assert(slot.buf == nil)
	layout := request_block_layout(state.config)
	block: [^]u8

	if pool := state.config.request_pool; pool != nil {
		assert(pool.block_bytes >= layout.bytes)
		taken, error := budget.block_take(pool)

		if error != nil {
			return false
		}

		block = taken
	} else {
		made, error := mem.alloc_bytes_non_zeroed(
			layout.bytes,
			budget.BLOCK_ALIGNMENT,
			live_allocator(state),
		)

		if error != nil {
			return false
		}

		block = raw_data(made)
	}

	slot.block = block
	slot.buf = block[layout.buf:][:stream_buffer_size(state.config)]
	fields := cast([^]Field)&block[layout.fields]
	slot.request_fields = fields[:request_field_limit(state.config)]
	slot.request_storage = block[layout.storage:][:request_field_bytes(state.config)]
	slot.response_wire = block[layout.wire:][:RESPONSE_WIRE]
	slot.buf_used, slot.fields_used, slot.storage_used, slot.wire_used = 0, 0, 0, 0
	return true
}

// Gives a slot's request block back, the octets and fields its request wrote
// wiped first: the next request that takes it, on any connection, finds none
// of them. The rest was never written, or was wiped by the request before.
live_request_block_give :: proc(state: ^Live, slot: ^In_Stream) {
	if slot.block == nil {
		assert(slot.buf == nil || slot.id & 3 != 0)
		return
	}

	assert(slot.buf_used <= len(slot.buf))
	assert(slot.wire_used <= len(slot.response_wire))
	wipe_prefix(slot.buf, slot.buf_used)
	wipe_prefix(slot.request_fields, slot.fields_used)
	wipe_prefix(slot.request_storage, slot.storage_used)
	wipe_prefix(slot.response_wire, slot.wire_used)

	if pool := state.config.request_pool; pool != nil {
		budget.block_give(pool, slot.block)
	} else {
		bytes := request_block_bytes(state.config)
		_ = mem.free_bytes(slot.block[:bytes], live_allocator(state))
	}

	slot.block = nil
	slot.buf, slot.request_fields, slot.request_storage, slot.response_wire = nil, nil, nil, nil
	slot.buf_used, slot.fields_used, slot.storage_used, slot.wire_used = 0, 0, 0, 0
}

// Wipes the first used elements of s.
wipe_prefix :: proc(s: $T/[]$E, used: int) {
	assert(used >= 0)
	assert(used <= len(s))
	if used > 0 {
		crypto.zero_explicit(raw_data(s), used * size_of(E))
	}
}

// Records how far a request wrote into one part of its block: the most it
// wrote there at once, which live_request_block_give wipes.
used_mark :: proc(used: ^int, n: int) {
	assert(n >= 0)
	used^ = max(used^, n)
}

// Frees storage that held a request, a response or a QPACK instruction,
// wiped first: freed memory keeps none of a peer's or an application's
// octets. Every give-back of such storage goes through these.
wiped_delete :: proc(s: $T/[]$E, allocator: mem.Allocator) {
	if len(s) > 0 {
		crypto.zero_explicit(raw_data(s), len(s) * size_of(E))
	}

	delete(s, allocator)
}

// wiped_delete for a growable buffer: every octet of its capacity.
wiped_delete_dynamic :: proc(d: ^[dynamic]$E) {
	if cap(d^) > 0 {
		crypto.zero_explicit(raw_data(d^), cap(d^) * size_of(E))
	}

	delete(d^)
	d^ = nil
}

// wiped_delete for one allocation.
wiped_free :: proc(p: ^$T, allocator: mem.Allocator) {
	if p == nil {
		return
	}

	crypto.zero_explicit(p, size_of(T))
	free(p, allocator)
}

// Appends octets to a buffer that holds a peer's data. A growth moves the
// buffer to a new block and wipes the old before freeing it, as append's
// reallocation would not. False when the allocator refused.
wiped_append :: proc(d: ^[dynamic]u8, octets: []u8) -> bool {
	need := len(d^) + len(octets)

	if need > cap(d^) {
		allocator := d.allocator

		if allocator.procedure == nil {
			allocator = context.allocator
		}

		grown, error := make([dynamic]u8, len(d^), max(need, 2 * cap(d^), 64), allocator)

		if error != nil {
			return false
		}

		copy(grown[:], d[:])
		wiped_delete_dynamic(d)
		d^ = grown
	}

	_, error := append(d, ..octets)
	assert(error == nil && cap(d^) >= need)

	return true
}

// The receive buffer of a stream's slot: a request stream's is in its
// request block (live_request_block); a unidirectional stream's, the peer's
// control and QPACK streams, is the connection's own, taken from its
// allocator and given back when the stream is quiet
// (live_slot_buffers_settle).
live_slot_buffer :: proc(state: ^Live, slot: ^In_Stream) -> bool {
	if slot.buf != nil {
		return true
	}

	if slot.id & 3 == 0 {
		return live_request_block(state, slot)
	}

	buffer, failed := make([]u8, stream_buffer_size(state.config), live_allocator(state))
	slot.buf = buffer

	return failed == nil
}

// Field and octet storage for a request section (in its request block), or
// for its trailers, which are taken from the connection's allocator: a
// request seldom has them.
live_slot_fields :: proc(state: ^Live, slot: ^In_Stream, trailers: bool) -> bool {
	if !trailers {
		return live_request_block(state, slot)
	}

	if slot.request_trailers == nil {
		// Trailers are bounded as the request head (RFC 9110 section 6.5).
		made, failed := make([]Field, request_field_limit(state.config), live_allocator(state))

		if failed != nil {
			return false
		}

		slot.request_trailers = made
	}

	if slot.trailer_storage == nil {
		made, failed := make([]u8, request_field_bytes(state.config), live_allocator(state))

		if failed != nil {
			return false
		}

		slot.trailer_storage = made
	}

	return true
}

live_slot_response_wire :: proc(state: ^Live, slot: ^In_Stream) -> bool {
	return live_request_block(state, slot)
}

// Returns everything a slot holds. The request views handed to the
// application borrow this storage, so the slot is released first.
live_slot_free :: proc(state: ^Live, slot: ^In_Stream) {
	allocator := live_allocator(state)

	if slot.block != nil {
		live_request_block_give(state, slot)
	} else {
		wiped_delete(slot.buf, allocator)
		slot.buf = nil
	}

	wiped_delete(slot.request_trailers, allocator)
	wiped_delete(slot.trailer_storage, allocator)
	wiped_free(slot.connect, allocator)
	slot.connect = nil
	slot.trailer_storage, slot.request_trailers = nil, nil
}

// The CRYPTO bytes of each level of the handshake, received (the backing of
// Live.crypto_in) and to send. Only the handshake needs them: live_prepare
// claims them and adoption gives them back, so an established connection does
// not hold 390 KiB it never reads again.
Live_Crypto :: struct {
	recv: [3][LIVE_CAP]u8,
	send: [3][LIVE_CAP]u8,
}

// What a connection holds only while its handshake runs: TLS, the QUIC
// handshake keys and CRYPTO reassembly, and the handshake's ECN
// validation. Allocated with the connection (live_prepare) and freed, wiped,
// once the transport took the keys over (live_adopt, live_early_confirm),
// so an established connection does not keep it.
Live_Handshake :: struct {
	// Zeroed when claimed; crypto and coverage, last, are not
	// (live_handshake_claim).
	hs:            quic.Handshake,
	owner:         tls.Server_Handshake,
	initial_mem:   [3][64]u8,
	crypto_in:     [3]quic.Crypto_Reassembly,
	handshake_ecn: Handshake_ECN,
	crypto:        Live_Crypto,
	// The coverage of each level's reassembly (crypto_in), left unzeroed
	// like crypto: crypto_reassembly_init zeroes what it uses.
	coverage:      [3][LIVE_COVERAGE]u8,
}

// The coverage a reassembly of LIVE_CAP octets needs, a bit an octet.
LIVE_COVERAGE :: (LIVE_CAP + 7) / 8

Live :: struct {
	// The QUIC connection the listener demuxes. First field, so the table's
	// ^quic.Server_Conn is this allocation. serial is the listener's number
	// for it, counted from one (Server_Request.connection); zero without one.
	// admitted_at is when the listener admitted it. request_quiet_at is when
	// it last held an open request (transport_now).
	using conn:                                                quic.Server_Conn,
	// Datagrams the connection's socket (or its listener's) gave on the
	// consecutive receives just made, and whether request phase deadlines
	// wait meanwhile (PHASE_RECEIVE_BACKLOG).
	receive_run:                                               int,
	// Why live_release_application releases the requests still open: the
	// connection ended (.Connection), or its idle timer did (.Deadline).
	release_reason:                                            Release_Reason,
	phase_hold:                                                bool,
	// What server_service knew after it last serviced the connection whole:
	// bytes_in when it last sent, whether nothing in flight could make it
	// send (live_quiet), and when its earliest timer is due (live_next_due,
	// and live_held_due while it holds requests; transport_now_us). A quiet
	// connection that took no datagram since is skipped until then, and so
	// is one that holds requests when the application marks its changes
	// (Live_Config.marks_changes). marked: the application changed one of
	// its requests (listener_mark), or its last service left work that
	// only another pass takes up; it is not skipped until serviced again.
	sent_bytes_in:                                             int,
	quiet:                                                     bool,
	marked:                                                    bool,
	next_due_us:                                               i64,
	// The listener that holds it (nil for one stepped alone, live_step), and
	// while it is out of the listener's ready set the place of its entry in
	// the listener's due heap (Server.due), counted from one; zero while it
	// is in the set.
	server:                                                    ^Server,
	due_at:                                                    int,
	// When the listener admitted it (Server_Conn.admitted_at) on the
	// monotonic clock of transport_now_us, which max_connection_duration
	// counts from; zero for a connection no listener admitted.
	admitted_us:                                               i64,
	// The glitch budget (unproductive_frames): tokens left, when it was last
	// refilled (transport_now), and whether it was filled.
	unproductive_left:                                         int,
	unproductive_at:                                           i64,
	unproductive_ready:                                        bool,
	// The millisecond (transport_now) of the last walk over the response
	// accounts (live_rate_accounts), once there was one.
	rate_walked_ms:                                            i64,
	rate_walked:                                               bool,
	// Whether request_idle_timeout already sent GOAWAY for it.
	request_idle_closing:                                      bool,
	// max_connection_duration already sent GOAWAY for it.
	duration_closing:                                          bool,
	idle:                                                      quic.Idle_State,
	peer_idle_ms, peer_ack_delay_ms:                           u64,
	// The peer's ack_delay_exponent (0x0a), which scales its ACK Delay.
	peer_ack_delay_exponent:                                   u64,
	// The peer's max_udp_payload_size, which bounds path MTU discovery.
	peer_max_udp_payload:                                      u64,
	handshake_deadline, timeout_until, timeout_last_sent:      i64,
	timeout_closing, timeout_sent, handshake_output_eliciting: bool,
	shutdown:                                                  Goaway_State,
	early_policy:                                              tls.Server_Early_Data_Config,
	ticket_policy:                                             tls.Server_Ticket_Config,
	early_profile:                                             [EARLY_PROFILE_SIZE]u8,
	reset_lease:                                               quic.Reset_CID_Lease,
	migration_ready:                                           bool,
	pending_output:                                            Pending_Datagram,
	peer_disables_migration:                                   bool,
	peer_identity:                                             tls.Peer_Identity,
	qpack:                                                     Qpack_Transport,
	config:                                                    Live_Config,
	on_request:                                                Request_Handler,
	on_request_user:                                           rawptr,
	on_request_release:                                        Request_Release,
	allocator:                                                 mem.Allocator,
	// Its handshake state (Live_Handshake), nil once established: hs,
	// owner, crypto_in, handshake_ecn and crypto are read through it.
	using handshake:                                           ^Live_Handshake,
	client_scid:                                               [20]u8,
	client_scid_len:                                           int,
	extra_cid:                                                 [LIVE_SCID_LEN]u8,
	extra_token:                                               [16]u8,
	installed:                                                 bool,
	have_app:                                                  bool,
	await_finished:                                            bool,
	// handshake_held (on the QUIC connection) is set when handshake_admit
	// returned true and release has not run. Established connections do not
	// keep it.
	hs_ready:                                                  bool,
	tls_ready:                                                 bool,
	limits_set:                                                bool,
	request_decoded:                                           bool,
	response_built:                                            bool,
	// The peer ended the connection with transport NO_ERROR or H3_NO_ERROR
	// (live_peer_closed, live_close_reason): its end was no fault. A close
	// this server started (GOAWAY then H3_NO_ERROR, an eviction) does not set
	// it; reason says why that connection ended. The integration suites read
	// it to tell a peer's graceful end from a failure.
	graceful:                                                  bool,
	recv_n:                                                    [3]int,
	fed:                                                       [3]int,
	send_n:                                                    [3]int,
	send_at:                                                   [3]int,
	// Handshake loss recovery for a validated peer. flight_at is when CRYPTO
	// data was last sent (transport_now), flight_pto the wait before it is
	// sent again. handshake_seen: a Handshake packet of the client was
	// accepted, which ends the Initial level (RFC 9001 section 4.9.1).
	flight_at, flight_pto:                                     i64,
	handshake_seen:                                            bool,
	ack_win:                                                   [3]Ack_Window,
	ack_dirty:                                                 [3]bool,
	next_pn:                                                   [3]u64,
	bytes_out:                                                 int,
	peer_max_data:                                             u64,
	peer_bidi_local:                                           u64,
	peer_uni:                                                  u64,
	peer_uni_streams:                                          u64,
	peer_active_cid:                                           u64,
	enc:                                                       Encoder,
	dec:                                                       Decoder,
	refs:                                                      [4]Section_Ref,
	ends:                                                      Endpoint_Streams,
	control:                                                   Out_Stream,
	encoder:                                                   Out_Stream,
	decoder:                                                   Out_Stream,
	// The slots of its streams, LIVE_SLOT_PAGE to a page: the first page in
	// place (in_first, enough for the peer's control and QPACK streams and a
	// few requests), the others taken when a stream needs a slot and given
	// back once none of their slots is in use (live_slot_pages_settle). A
	// slot keeps its place while in use: the application holds requests that
	// point into it.
	in_first:                                                  Live_Slot_Page,
	in_pages:                                                  [LIVE_SLOT_PAGES]^Live_Slot_Page,
	// Where each stream in use has its slot (live_slot_find). Only
	// live_in_stream claims a slot and live_slot_clear gives it back, so it
	// stays exact.
	slot_index:                                                [LIVE_SLOT_INDEX]Live_Slot_Entry,
	// Which slots of each page are in use, a bit a slot: live_slot_claim
	// finds a free one without looking at the slots.
	slot_used:                                                 [LIVE_SLOT_PAGES]u8,
	// Slots holding a request the application has not released
	// (live_slot_open), kept by live_in_stream, live_release and
	// live_slot_clear.
	open_requests:                                             int,
	reason:                                                    string,
	reason_buf:                                                [180]u8,
	// The connection is ending (the second GOAWAY went out, or a local
	// deadline closed it): a request stream that opens afterwards is refused
	// with H3_REQUEST_REJECTED (live_request_frames). In-flight requests
	// still finish, and datagrams are still taken.
	draining:                                                  bool,
	// The index of the listener that admitted it, which marks the connection
	// ids it issues (quic.Listener.shards).
	cid_shard:                                                 Maybe(u8),
	// Empty keeps CURL_BODY. on_path wins when set.
	reply:                                                     string,
	on_path:                                                   Path_Handler,
	on_path_user:                                              rawptr,
}

die :: proc(state: ^Live, reason: string) {
	if state.dead {
		return
	}

	// An established connection is told it is over (die_h3 gives the code
	// where one is known), so the peer does not wait out its deadlines.
	live_close_notify(state, .H3_Internal_Error)

	state.dead = true
	state.reason = reason

	if state.transport.idle_expired {
		state.reason = "idle timeout"
		live_close(state)
	}
}

// Ends the connection for an HTTP/3 error. An established connection is
// closed with the error's code, so the peer learns why and need not wait for
// its idle timeout (RFC 9114 section 8).
die_h3 :: proc(state: ^Live, site: string, failure: Error, scope: Error_Scope) {
	live_die(state, site, failure, error_code(failure, scope))
}

// Ends the connection for failure, closing with code (H3_INTERNAL_ERROR when
// the failure has none to tell the peer).
live_die :: proc(state: ^Live, site: string, failure: Error, code: Error_Code) {
	if state.dead {
		return
	}

	live_close_notify(state, code if code != .None else .H3_Internal_Error)

	state.reason = fmt.bprintf(state.reason_buf[:], "%s error %v code %v", site, failure, code)
	state.dead = true
}

// Closes an established connection with an application error and writes the
// packet that says so. A transport that has already failed sends its own
// CONNECTION_CLOSE, with its transport error, instead; one that closed or
// drains refuses, and nothing is sent.
live_close_notify :: proc(state: ^Live, code: Error_Code) {
	if !state.adopted {
		return
	}

	if quic.close_with_application_error(&state.transport, u64(code)) != .None &&
	   state.transport.phase != .Failed {
		return
	}

	packet: [1200]u8
	n, to, _ := application_pump(
		&state.transport,
		state.migration_ready,
		state.peer,
		transport_now_us(),
		packet[:],
	)

	if n > 0 {
		_ = udp_submit(
			state.socket,
			&state.pending_output,
			packet[:n],
			to,
			quic.output_ecn(&state.transport),
			&state.transport,
		)
	}
}

die_num :: proc(state: ^Live, label: string, value: u64) {
	if state.dead {
		return
	}

	live_close_notify(state, .H3_Internal_Error)

	state.reason = fmt.bprintf(state.reason_buf[:], "%s %d", label, value)
	state.dead = true
}

// A connection this server ended keeps its closing state (RFC 9000 section
// 10.2) until quic.drain_complete, about three probe timeouts: the listener
// keeps it in its slot, gives it the peer's datagrams and sends what the
// transport owes, the retained CONNECTION_CLOSE on the 1st, 2nd, 4th, ...
// datagram (section 10.2.1). A lost close then costs the peer one round trip,
// not its idle timeout. A newcomer may take the slot.
live_closing :: proc(state: ^Live) -> bool {
	return(
		state != nil &&
		state.dead &&
		state.adopted &&
		(state.transport.phase == .Draining || state.transport.phase == .Failed) &&
		!quic.drain_complete(&state.transport, transport_now_us()) \
	)
}

// A datagram for a connection in its closing state.
live_closing_ingest :: proc(state: ^Live, datagram: []u8) {
	if !live_closing(state) {
		return
	}

	_ = quic.ingest(&state.transport, transport_now_us(), state.transport.model.path, datagram)
	live_closing_send(state)
}

// Sends what a closing connection owes: a datagram the socket held back, then
// the CONNECTION_CLOSE when it is due again.
live_closing_send :: proc(state: ^Live) {
	if !udp_flush(state.socket, &state.pending_output) {
		return
	}

	packet: [1200]u8
	n, to, _ := application_pump(
		&state.transport,
		state.migration_ready,
		state.peer,
		transport_now_us(),
		packet[:],
	)

	if n > 0 {
		_ = udp_submit(
			state.socket,
			&state.pending_output,
			packet[:n],
			to,
			quic.output_ecn(&state.transport),
			&state.transport,
		)
	}
}

// Gives back the handshake reservation, once. Safe to call again.
live_handshake_release :: proc(state: ^Live) {
	if state == nil || !state.handshake_held {
		return
	}

	state.handshake_held = false
	if release := state.config.handshake_release; release != nil {
		release(state.config.handshake_user)
	}
}

live_close :: proc(state: ^Live) {
	if state == nil {
		return
	}

	live_release_application(state)

	if state.have_socket {
		net.close(state.socket)
		state.have_socket = false
	}

	if state.transport.initialized || state.adopted || state.early_started {
		quic.connection_destroy(&state.transport)
		state.adopted = false
		state.early_started = false
	}

	pending_release(&state.pending_output)
	live_reset_release(state)
}

// Gives back everything of a connection but its transport, socket and reset
// lease: the handshake reservation, TLS and QPACK state, and its requests to
// the application. A connection in its closing state (live_closing) needs no
// more; live_close does the rest. Safe to call again.
live_release_application :: proc(state: ^Live) {
	live_handshake_release(state)
	live_handshake_free(state)

	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(state, slot_at) or_continue
		live_release(state, slot, state.release_reason)
	}

	live_slots_free(state)
	qpack_transport_destroy(&state.qpack)
}

// Allocates the connection's handshake state (Live_Handshake) and sets each
// level's CRYPTO reassembly on its buffers. The buffers, last and most of
// it, are left unzeroed: a reassembly reads only the bytes it was given, and
// live_queue_send writes before a send reads.
live_handshake_claim :: proc(state: ^Live) -> bool {
	assert(state.handshake == nil)
	memory, failed := mem.alloc_bytes_non_zeroed(
		size_of(Live_Handshake),
		align_of(Live_Handshake),
		live_allocator(state),
	)

	if failed != nil {
		return false
	}

	state.handshake = cast(^Live_Handshake)raw_data(memory)
	mem.zero(state.handshake, int(offset_of(Live_Handshake, crypto)))

	for level in 0 ..< 3 {
		e := quic.crypto_reassembly_init(
			&state.crypto_in[level],
			state.crypto.recv[level][:],
			state.coverage[level][:],
		)
		assert(e == .None)
	}

	return true
}

// Ends TLS and the QUIC handshake keys, and wipes and frees the handshake
// state: the transport holds the keys once adopted. Safe to call again.
live_handshake_free :: proc(state: ^Live) {
	if state.handshake == nil {
		return
	}

	// The transport took the handshake, its reassemblies pointing into this
	// state: they let it go before it is freed. It took it whenever it was
	// initialized (quic.adopt_established, early adoption), even when the
	// adoption failed after and left adopted false.
	if state.transport.initialized {
		quic.connection_release_crypto(&state.transport)
	}

	if state.tls_ready {
		tls.server_handshake_destroy(&state.owner)
		state.tls_ready = false
	}

	if state.hs_ready {
		quic.handshake_fail(&state.hs)
		state.hs_ready = false
	}

	crypto.zero_explicit(state.handshake, size_of(Live_Handshake))
	free(state.handshake, live_allocator(state))
	state.handshake = nil
}

// Binds the explicit caller endpoint. Zero port requests an ephemeral port.
live_listen :: proc(state: ^Live) -> (port: int, ok: bool) {
	if !live_prepare(state) {
		return 0, false
	}

	socket, opened := udp_socket_open(net.family_from_endpoint(state.config.endpoint))

	if !opened {
		die(state, "socket")
		return 0, false
	}

	if policy := net.udp_disable_fragmentation(
		socket,
		net.family_from_endpoint(state.config.endpoint),
	);
	   policy.status != .Configured {
		net.close(socket)
		die(state, "udp fragmentation")
		return 0, false
	}

	state.socket = socket
	state.have_socket = true
	state.ecn_capable = net.udp_enable_ecn(socket, net.family_from_endpoint(state.config.endpoint))
	handshake_ecn_init(&state.handshake_ecn, state.config.ecn, state.ecn_capable)

	if net.bind(socket, state.config.endpoint) != .None {
		die(state, "bind")
		return 0, false
	}

	if net.set_option(socket, .Receive_Timeout, 50 * time.Millisecond) != nil {
		die(state, "timeout")
		return 0, false
	}

	bound, berr := net.bound_endpoint(socket)

	if berr != .None {
		die(state, "bound endpoint")
		return 0, false
	}

	return int(bound.port), true
}

// Everything a connection needs except a socket: configuration checks, TLS and
// QUIC handshake state, QPACK and the server's unidirectional stream preambles.
// A listener prepares each admitted peer this way and lends it its own socket.
live_prepare :: proc(state: ^Live) -> bool {
	if state == nil || !live_config_valid(state.config) {
		return false
	}

	// Once: a second would put new TLS state and a socket over the first.
	if state.handshake != nil || state.installed || state.have_socket || state.adopted {
		return false
	}

	state.peer_ack_delay_ms = 25
	// RFC 9000's default, for a peer that does not advertise one.
	state.peer_ack_delay_exponent = 3
	state.peer_max_udp_payload = PEER_MAX_UDP_PAYLOAD
	state.pending_output.allocator = live_allocator(state)

	if state.config.on_request != nil {
		state.on_request = state.config.on_request
		state.on_request_user = state.config.on_request_user
		state.on_request_release = state.config.on_request_release
	}

	if !live_handshake_claim(state) {
		die(state, "handshake state")
		return false
	}

	handshake_config := tls.SERVER_HANDSHAKE_DEFAULT_CONFIG
	handshake_config.client_auth = state.config.client_auth
	handshake_config.tickets = live_early_configure(state)

	if tls.server_handshake_init(&state.owner, handshake_config, context.allocator) != nil {
		die(state, "server handshake")
		return false
	}

	state.tls_ready = true
	if quic.handshake_init(
		   &state.hs,
		   .Server,
		   []string{ "h3" },
		   state.initial_mem[0][:],
		   state.initial_mem[1][:],
		   state.initial_mem[2][:],
	   ) !=
	   .None {
		die(state, "handshake init")
		return false
	}

	state.hs_ready = true

	crypto.rand_bytes(state.scid[:])
	quic.cid_mark(state.scid[:], state.cid_shard)
	state.peer_active_cid = 2
	state.control.id = 3
	state.encoder.id = 7
	state.decoder.id = 11

	// The decoder takes every section the advertised size and the configured
	// field octets allow; a smaller built-in ceiling would answer 431 to
	// requests this server said it accepts. Trailers have the same bounds.
	if error := qpack_transport_init(
		&state.qpack,
		&state.enc,
		&state.dec,
		state.config.qpack,
		request_section_size(state.config),
		request_field_bytes(state.config),
	); error != nil {
		die_h3(state, "qpack init", error, .None)
		return false
	}

	settings := [?]Setting {
		{ SETTING_QPACK_MAX_TABLE_CAPACITY, u64(state.config.qpack.table_capacity) },
		{ SETTING_QPACK_BLOCKED_STREAMS, u64(state.config.qpack.blocked_streams) },
		{ SETTING_MAX_FIELD_SECTION_SIZE, request_section_size(state.config) },
		{ SETTING_ENABLE_CONNECT_PROTOCOL, 0 },
	}

	if state.config.enable_connect_protocol {
		settings[len(settings) - 1].value = 1
	}

	cn, cerr, cerr_scope := encode_control(state.control.data[:], settings[:])

	if cerr != nil {
		die_h3(state, "control", cerr, cerr_scope)
		return false
	}

	state.control.n = cn
	en, eerr := varint_encode(state.encoder.data[:], STREAM_ENCODER)

	if eerr != nil || en <= 0 {
		die_h3(state, "encoder stream", eerr, .None)
		return false
	}

	state.encoder.n = en
	dn, derr := varint_encode(state.decoder.data[:], STREAM_DECODER)

	if derr != nil || dn <= 0 {
		die_h3(state, "decoder stream", derr, .None)
		return false
	}

	state.decoder.n = dn

	return true
}

when ODIN_TEST {
	// A receive failure a test injects on its own thread (udp_receive): the
	// receive after receive_fault_after real ones fails with it, once.
	@(thread_local)
	receive_fault: net.UDP_Recv_Error
	@(thread_local)
	receive_fault_after: int
}

// One receive. A test may inject a failure (receive_fault).
udp_receive_once :: proc(
	socket: net.UDP_Socket,
	buf: []u8,
) -> (int, net.Endpoint, net.UDP_Metadata, net.UDP_Recv_Error) {
	when ODIN_TEST {
		if receive_fault != nil {
			if receive_fault_after == 0 {
				fault := receive_fault
				receive_fault = nil
				return 0, {}, {}, fault
			}

			receive_fault_after -= 1
		}
	}

	return net.recv_udp_metadata(socket, buf)
}

// How many times a receive that a transient failure interrupted is tried
// again (udp_receive).
RECEIVE_RETRIES :: 4

// A receive failure that says nothing about the socket: a signal, or the
// kernel short of buffers for the datagram or its control data (memory
// pressure). The socket may still hold datagrams.
receive_transient :: proc(e: net.UDP_Recv_Error) -> bool {
	return e == .Interrupted || e == .Insufficient_Resources
}

// One datagram from socket. A receive a transient failure interrupts
// (receive_transient) is tried again, up to RECEIVE_RETRIES times: taken as
// an empty socket, it ended a listener's turn short of its datagrams and
// dropped the hold on the connections' timers (live_hold) while their peers'
// datagrams still waited, so a deadline could be judged before them.
udp_receive :: proc(
	socket: net.UDP_Socket,
	buf: []u8,
) -> (n: int, from: net.Endpoint, metadata: net.UDP_Metadata, e: net.UDP_Recv_Error) {
	for _ in 0 ..= RECEIVE_RETRIES {
		n, from, metadata, e = udp_receive_once(socket, buf)
		if !receive_transient(e) {
			return
		}
	}

	return
}

// udp_receive for a listener's batch (quic.Listener_Hooks.receive): up to
// len(batch) datagrams, tried again after a transient failure as udp_receive
// is.
udp_receive_many :: proc(
	socket: net.UDP_Socket,
	batch: []quic.Received_Datagram,
) -> (count: int, e: net.UDP_Recv_Error) {
	for _ in 0 ..= RECEIVE_RETRIES {
		count, e = udp_receive_many_once(socket, batch)
		if !receive_transient(e) {
			return
		}
	}

	return
}

// One batch receive. A test may inject a failure (receive_fault); until it
// does, each receive takes one datagram, so that the count before it is in
// datagrams.
udp_receive_many_once :: proc(
	socket: net.UDP_Socket,
	batch: []quic.Received_Datagram,
) -> (int, net.UDP_Recv_Error) {
	when ODIN_TEST {
		if receive_fault != nil {
			if receive_fault_after == 0 {
				fault := receive_fault
				receive_fault = nil
				return 0, fault
			}

			receive_fault_after -= 1
			return quic.socket_receive_many(socket, batch[:1])
		}
	}

	return quic.socket_receive_many(socket, batch)
}

// A receive that found nothing to read before the socket's receive timeout.
// The fork reports an expired SO_RCVTIMEO as EAGAIN, which is .Would_Block,
// and only ETIMEDOUT as .Timeout; a signal is .Interrupted. Each is a quiet
// turn on which retransmissions, acknowledgements and deadlines still run.
receive_idle :: proc(e: net.UDP_Recv_Error) -> bool {
	return e == .Timeout || e == .Would_Block || e == .Interrupted
}

live_step :: proc(state: ^Live) -> bool {
	if state == nil || !state.have_socket {
		return false
	}

	// A connection that closed answers its peer until it drains, as the
	// listener's do (live_closing): true while that lasts.
	if state.dead {
		if !live_closing(state) {
			return false
		}

		buf: [RECEIVE_DATAGRAM_CAP]u8
		n, from, rerr := net.recv_udp(state.socket, buf[:])

		if rerr == nil && n > 0 && from == state.peer {
			live_closing_ingest(state, buf[:n])
		} else {
			live_closing_send(state)
		}

		return live_closing(state)
	}

	// I/O before timers: the socket is read first, and the timers (the request
	// phase deadlines, the handshake deadline, the idle timeout) are judged
	// only once it holds nothing more, or after PHASE_RECEIVE_BACKLOG
	// datagrams in a row. A step that takes a datagram holds them
	// (phase_hold): more of the peer's may wait behind it.
	buf: [RECEIVE_DATAGRAM_CAP]u8
	n, from, metadata, rerr := udp_receive(state.socket, buf[:])

	if receive_idle(rerr) {
		state.receive_run = 0
		live_hold(state, false)

		if !live_timing_tick(state) {
			return false
		}

		if state.have_peer {
			live_send(state)
		}

		return !state.dead
	}

	if rerr != nil || n <= 0 {
		live_hold(state, false)
		if !live_timing_tick(state) {
			return false
		}

		return !state.dead
	}

	state.receive_run += 1
	live_hold(state, state.receive_run <= PHASE_RECEIVE_BACKLOG)

	if !state.phase_hold && !live_timing_tick(state) {
		return false
	}

	inv, ie := quic.invariant_decode(buf[:n])

	if ie == .None && inv.long_header && inv.version != 0 && inv.version != 1 {
		_ = version_negotiation_reply(state.socket, from, buf[:n])
		return !state.dead
	}

	if state.have_peer && !state.adopted && from != state.peer {
		return true
	}

	state.incoming_peer = from
	state.incoming_metadata = metadata

	if !state.have_peer {
		_, authenticated := initial_datagram_authenticated(buf[:n])

		if !authenticated {
			return true
		}

		state.have_peer = true
		state.peer = from
	}

	state.bytes_in += n
	live_ingest(state, buf[:n])

	if !state.dead {
		live_send(state)
	}

	return !state.dead
}

live_ingest :: proc(state: ^Live, datagram: []u8) {
	if state.dead {
		live_closing_ingest(state, datagram)
		return
	}

	if !live_timing_tick(state) {
		return
	}

	if state.timeout_closing {
		// The closing state answers the peer's datagrams with the retained
		// CONNECTION_CLOSE (RFC 9000 section 10.2.1): the transport counts
		// each one and owes the close again on the 1st, 2nd, 4th, ... of
		// them, as live_closing_ingest gives it those of a connection die
		// ended. A lost close then costs the peer one round trip, not its
		// idle timeout.
		if state.adopted {
			path := state.transport.model.path
			_ = quic.ingest(&state.transport, transport_now_us(), path, datagram)
		}

		live_deadline_send(state)
		return
	}

	if state.have_peer {
		live_timing_start(state, transport_now())
	}

	at := 0
	first_destination: []u8

	for at < len(datagram) && !state.dead {
		view, consumed, err := quic.packet_decode_v1(datagram[at:], LIVE_SCID_LEN)

		if err == .Unsupported_Version {
			if state.have_peer {
				_ = version_negotiation_reply(state.socket, state.peer, datagram[at:])
			}

			return
		}

		if err != .None || consumed <= 0 {
			if state.adopted && quic.observe_unrouted_reset(&state.transport, datagram[at:]) {
				live_reset_terminal(state)
			}

			return
		}

		if at == 0 {
			first_destination = view.invariant.destination_id
		} else if string(view.invariant.destination_id) != string(first_destination) {
			at += consumed
			continue
		}

		packet := datagram[at:][:consumed]
		at += consumed
		if state.installed &&
		   (view.kind == .Initial || view.kind == .Handshake || view.kind == .Zero_RTT) &&
		   string(view.invariant.source_id) != string(state.client_scid[:state.client_scid_len]) {
			continue
		}

		if state.adopted &&
		   view.kind != .One_RTT &&
		   !(view.kind == .Zero_RTT && state.early_confirmed) {
			continue
		}

		switch view.kind {
		case .Initial:
			// Initial keys are discarded with the first Handshake packet of
			// the client: anyone who saw its first datagram can forge an
			// Initial, and must not reach a handshake that has moved on.
			if state.handshake_seen {
				continue
			}

			live_open_initial(state, packet, len(datagram))
		case .Handshake:
			if !state.have_handshake {
				continue
			}

			if live_open_protected(state, packet, .Handshake, 0) {
				state.validated = true
				state.handshake_seen = true
			}
		case .One_RTT:
			if !state.have_app || !state.complete {
				continue
			}

			if !live_adopt(state) {
				return
			}

			from := state.incoming_peer

			if from.address == nil {
				from = state.peer
			}

			if e := quic.ingest_from_ecn(
				&state.transport,
				transport_now_us(),
				from,
				packet,
				state.incoming_metadata.ecn,
				state.incoming_metadata.ecn_valid,
			); e != .None && e != .Discarded {
				if e == .Stateless_Reset {
					live_reset_terminal(state)
					return
				}

				die_num(state, "application packet", u64(e))
				return
			}

			// The peer's CONNECTION_CLOSE ends the connection with the peer's
			// code (RFC 9000 section 10.2.2): nothing more is sent on it, and
			// a write that failed because the transport drains would otherwise
			// be the reason on record.
			if code, application, closed := quic.peer_close(&state.transport); closed {
				live_peer_closed(state, code, application)
				return
			}

			live_receive_application(state)
		case .Zero_RTT:
			if !live_early_ingest(state, packet) {
				return
			}
		case .Retry, .Version_Negotiation:
			continue
		}
	}
}

live_open_initial :: proc(state: ^Live, packet: []u8, datagram_size: int = 0) {
	udp_size := datagram_size

	if udp_size == 0 {
		udp_size = len(packet)
	}

	view, consumed, err := quic.packet_decode_v1(packet)

	if err != .None || view.kind != .Initial || consumed != len(packet) {
		return
	}

	if state.installed &&
	   string(view.invariant.source_id) != string(state.client_scid[:state.client_scid_len]) {
		return
	}

	saved_retry := state.retry
	saved_scid := state.scid
	saved_validated := state.validated
	accepted := false

	defer if !accepted {
		state.retry = saved_retry
		state.scid = saved_scid
		state.validated = saved_validated
	}

	if udp_size < 1200 || !live_retry_initial(state, view, udp_size) {
		return
	}

	// Keep provisional Initial keys and CID choices local until the AEAD tag
	// verifies. A malformed first packet cannot install a poisoned connection.
	candidate := state.hs
	defer crypto.zero_explicit(&candidate, size_of(candidate))
	handshake := &state.hs

	if !state.installed {
		handshake = &candidate
		if len(view.invariant.destination_id) > len(state.odcid) { return }
		if len(view.invariant.source_id) > len(state.client_scid) { return }

		pe, se := quic.handshake_install_initial(handshake, view.invariant.destination_id)

		if pe != .None || se != .None {
			return
		}
	}

	local: [4096]u8

	if len(packet) > len(local) {
		return
	}

	copy(local[:len(packet)], packet)

	if quic.handshake_header_protection_remove(handshake, local[:len(packet)], .Initial) != .None {
		return
	}

	opened, _, oerr := quic.packet_decode_v1(local[:len(packet)])

	if oerr != .None {
		return
	}

	fields, ferr := quic.unprotected_fields_decode(opened, local[:len(packet)])

	if ferr != .None {
		return
	}

	full, rerr := quic.handshake_reconstruct_pn(
		handshake,
		.Initial,
		u64(fields.packet_number),
		fields.packet_number_length * 8,
	)

	if rerr != .None {
		return
	}

	header_n := opened.packet_number_offset + fields.packet_number_length
	plain: [4096]u8
	pn, perr := quic.handshake_payload_open(
		handshake,
		plain[:],
		local[:header_n],
		local[header_n:len(packet)],
		.Initial,
		full,
	)

	if perr != .None {
		return
	}

	if fields.reserved_bits != 0 {
		die(state, "reserved bits")
		return
	}

	check := handshake_frames_validate(plain[:pn], 0, state.next_pn[0], &state.crypto_in[0])

	if check.error_code != 0 {
		return
	}

	if check.close {
		live_close_reason(state, check.close_payload, false)
		return
	}

	accepted = true

	if !state.installed {
		state.hs = candidate
		live_retry_original_id(state, view.invariant.destination_id)
		state.client_scid_len = copy(state.client_scid[:], view.invariant.source_id)
		state.installed = true
	}

	quic.handshake_note_authenticated_pn(&state.hs, .Initial, full)
	quic.idle_received(&state.idle, transport_now())

	if state.early_started {
		quic.idle_received(&state.transport.idle, transport_now_us())
	}

	handshake_ecn_receive(&state.handshake_ecn, 0, full, state.incoming_metadata)
	live_note_ack(state, .Initial, full, check.eliciting)

	if !live_reset_bind(state) {
		return
	}

	if !live_take_crypto(state, .Initial, plain[:pn], true) {
		return
	}
}

live_open_protected :: proc(state: ^Live, packet: []u8, level: Live_Level, dcid_len: int) -> bool {
	if level == .Application && (!state.have_app || !state.hs.handshake_complete) {
		return false
	}

	local: [4096]u8

	if len(packet) > len(local) {
		return false
	}

	copy(local[:len(packet)], packet)
	qlevel := live_quic_level(level)
	kind := quic.Packet_Kind.Handshake

	if level == .Application {
		kind = .One_RTT
	}

	if quic.handshake_header_protection_remove(
		&state.hs,
		local[:len(packet)],
		qlevel,
		dcid_len,
	) != .None {
		return false
	}

	pn_offset := 0
	pn_len := 0

	if level == .Application {
		pn_offset = 1 + dcid_len

		if pn_offset >= len(packet) {
			return false
		}

		pn_len = int(local[0] & 3) + 1
	} else {
		opened, _, oerr := quic.packet_decode_v1(local[:len(packet)])

		if oerr != .None || opened.kind != kind {
			return false
		}

		fields, ferr := quic.unprotected_fields_decode(opened, local[:len(packet)])

		if ferr != .None {
			return false
		}

		pn_offset = opened.packet_number_offset
		pn_len = fields.packet_number_length
	}

	if pn_offset + pn_len > len(packet) {
		return false
	}

	truncated: u64

	for b in local[pn_offset:pn_offset + pn_len] {
		truncated = (truncated << 8) | u64(b)
	}

	full, rerr := quic.handshake_reconstruct_pn(&state.hs, qlevel, truncated, pn_len * 8)

	if rerr != .None {
		return false
	}

	plain: [4096]u8
	n, perr := quic.handshake_payload_open(
		&state.hs,
		plain[:],
		local[:pn_offset + pn_len],
		local[pn_offset + pn_len:len(packet)],
		qlevel,
		full,
	)

	if perr == .Invalid_Header {
		live_handshake_error(state, { error_code = 0x0a })
		return false
	}

	if perr != .None {
		return false
	}

	reserved_mask: u8 = 0x0c

	if level == .Application {
		reserved_mask = 0x18
	}

	if local[0] & reserved_mask != 0 {
		live_handshake_error(state, { error_code = 0x0a })
		return false
	}

	if level == .Application {
		return false
	}

	check := handshake_frames_validate(
		plain[:n],
		int(level),
		state.next_pn[int(level)],
		&state.crypto_in[int(level)],
	)

	if check.error_code != 0 {
		live_handshake_error(state, check)
		return false
	}

	if check.close {
		live_close_reason(state, check.close_payload, false)
		return false
	}

	quic.handshake_note_authenticated_pn(&state.hs, qlevel, full)
	quic.idle_received(&state.idle, transport_now())

	if state.early_started {
		quic.idle_received(&state.transport.idle, transport_now_us())
	}

	handshake_ecn_receive(&state.handshake_ecn, int(level), full, state.incoming_metadata)
	live_note_ack(state, level, full, check.eliciting)

	return live_take_crypto(state, level, plain[:n], true)
}

live_note_ack :: proc(state: ^Live, level: Live_Level, pn: u64, eliciting: bool = true) {
	w := &state.ack_win[int(level)]

	if !w.have {
		w.have = true
		w.base = pn
		w.bits = 1
	} else if pn >= w.base && pn < w.base + 64 {
		w.bits |= u64(1) << uint(pn - w.base)
	} else if pn >= w.base + 64 {
		shift := pn - (w.base + 63)

		if shift >= 64 {
			w.base = pn
			w.bits = 1
		} else {
			w.bits >>= uint(shift)
			w.base += shift
			w.bits |= u64(1) << uint(pn - w.base)
		}
	}

	if eliciting {
		state.ack_dirty[int(level)] = true
	}
}

live_take_crypto :: proc(
	state: ^Live,
	level: Live_Level,
	plain: []u8,
	admitted: bool = false,
) -> bool {
	if !admitted {
		check := handshake_frames_validate(
			plain,
			int(level),
			state.next_pn[int(level)],
			&state.crypto_in[int(level)],
		)

		if check.error_code != 0 {
			if level != .Initial {
				live_handshake_error(state, check)
			}

			return false
		}

		if check.close {
			live_close_reason(state, check.close_payload, false)
			return false
		}
	}

	at := 0

	for at < len(plain) {
		id, n, error := quic.varint_decode(plain[at:])

		if error != .None {
			live_handshake_error(state, { error_code = 1 })
			return false
		}

		at += n

		switch id {
		case 0, 1:
		case 2, 3:
			ack, used, valid := handshake_ack_decode(plain[at:], id == 3)

			if !valid || ack.largest >= state.next_pn[int(level)] {
				live_handshake_error(state, { error_code = 1, frame_type = id })
				return false
			}

			_ = handshake_ecn_ack(&state.handshake_ecn, int(level), ack, id == 3)
			at += used
		case 6:
			offset, ok := live_read_var(plain, &at)
			length, good := live_read_var(plain, &at)

			if !ok || !good || length > u64(len(plain) - at) {
				live_handshake_error(state, { error_code = 1, frame_type = 6 })
				return false
			}

			if length > 0 {
				if !live_write_recv(state, level, int(offset), plain[at:at + int(length)]) {
					return false
				}
			}

			at += int(length)
		case 0x1c:
			live_close_reason(state, plain[at:], false)
			return false
		case:
			live_handshake_error(state, { error_code = 1, frame_type = id })
			return false
		}
	}

	return live_feed(state, level)
}

live_write_recv :: proc(state: ^Live, level: Live_Level, offset: int, data: []u8) -> bool {
	assert(state.handshake != nil)
	i := int(level)
	// A later CRYPTO offset is a hole, not a failure. The contiguous prefix
	// is the only byte range fed to TLS.
	err := quic.crypto_reassembly_write(&state.crypto_in[i], u64(offset), data)

	if err != .None {
		die(state, "crypto reassembly")
		return false
	}

	ready, rerr := quic.crypto_reassembly_bytes(&state.crypto_in[i])

	if rerr != .None {
		die(state, "crypto reassembly")
		return false
	}

	state.recv_n[i] = len(ready)

	return true
}

live_feed :: proc(state: ^Live, level: Live_Level) -> bool {
	i := int(level)

	for state.fed[i] < state.recv_n[i] {
		slice := state.crypto.recv[i][state.fed[i]:state.recv_n[i]]

		if state.await_finished {
			if level != .Handshake {
				return true
			}

			if len(slice) > 36 {
				slice = slice[:36]
			}
		}

		consumed, status, err := tls.server_handshake_feed(
			&state.owner,
			live_tls_level(level),
			slice,
		)

		if err != nil {
			live_crypto_error(state, "tls feed", tls.quic_crypto_error(err))
			return false
		}

		state.fed[i] += consumed

		if status == .Need_Event_Drain || status == .Await_Flight {
			if !live_drain(state) {
				return false
			}

			if consumed == 0 && status == .Await_Flight {
				return true
			}

			continue
		}

		if status == .Need_Input || status == .Await_Client_Finished {
			if status == .Await_Client_Finished {
				state.await_finished = true
			}

			if consumed == 0 {
				return true
			}

			continue
		}

		if status == .Terminal {
			live_crypto_error(state, "tls terminal", tls.quic_crypto_error(err))
			return false
		}

		if consumed == 0 {
			return true
		}
	}

	return true
}

live_drain :: proc(state: ^Live) -> bool {
	for {
		event, err := tls.server_handshake_peek(&state.owner)

		if err != nil {
			die(state, "tls peek")
			return false
		}

		#partial switch event.kind {
		case .None:
			return true
		case .Peer_Parameters:
			// A ClientHello without quic_transport_parameters is refused with
			// missing_extension (RFC 9001 section 8.2).
			if !event.peer.has_quic_transport_parameters {
				live_crypto_error(state, "transport parameters missing", 0x100 + 109)
				return false
			}

			if !live_accept_peer_parameters(state, event.peer.quic_transport_parameters) {
				return false
			}

			params: [256]u8
			n := live_transport_parameters(
				params[:],
				state.odcid[:state.odcid_len],
				state.scid[:],
				idle_config_ms(state.config.idle),
				u64(request_stream_limit(state.config)),
			)
			n = live_retry_parameters(state, params[:], n)
			n = live_reset_parameters(state, params[:], n)
			se := tls.server_handshake_select_parameters(
				&state.owner,
				event.id,
				{
					mode = .QUIC,
					next_protos = []string{ "h3" },
					quic_transport_parameters = params[:n],
				},
			)
			if se != nil {
				live_crypto_error(state, "parameters", tls.quic_crypto_error(se))
				return false
			}

			cert := tls.server_handshake_select_certificate(
				&state.owner,
				state.config.certificates,
				state.config.get_certificate,
				state.config.get_certificate_user,
			)
			fe := tls.server_handshake_start_flight(&state.owner, cert, quic.turn_clock_wall())

			if fe != nil {
				live_crypto_error(state, "flight", tls.quic_crypto_error(fe))
				return false
			}
		case .Handshake_Bytes:
			if !live_queue_send(state, live_level_from_tls(event.level), event.bytes) {
				return false
			}

			if tls.server_handshake_accept(&state.owner, event.id) != nil {
				die(state, "accept bytes")
				return false
			}
		case .Early_Traffic_Secret:
			if !live_early_start(state, event.secret[:]) {
				return false
			}

			if tls.server_handshake_accept(&state.owner, event.id) != nil {
				die(state, "accept early secret")
				return false
			}
		case .Traffic_Secret:
			if !live_install_secret(state, event) {
				return false
			}

			if tls.server_handshake_accept(&state.owner, event.id) != nil {
				die(state, "accept secret")
				return false
			}
		case .Complete:
			state.peer_identity = tls.server_handshake_peer_identity(&state.owner)
			state.complete = true
			// The handshake is over. The slot is for handshakes in progress.
			live_handshake_release(state)
			state.hs.handshake_complete = true
			state.hs.peer_authenticated = true
			state.hs.have_one_rtt = true
			if tls.server_handshake_accept(&state.owner, event.id) != nil {
				die(state, "accept complete")
				return false
			}
		case .Fatal:
			live_crypto_error(state, "tls fatal", tls.quic_crypto_error(event.error))
			return false
		}
	}
}

live_install_secret :: proc(state: ^Live, event: tls.Server_Handshake_Event) -> bool {
	if len(event.secret) != 32 {
		die(state, "secret length")
		return false
	}

	secret: [32]u8
	copy(secret[:], event.secret)
	defer crypto.zero_explicit(&secret, size_of(secret))
	qlevel := tls.Quic_Secret_Level.Handshake

	if event.level == .Application {
		qlevel = .Application
	}

	keys, err := tls.quic_packet_keys_derive(secret, qlevel)
	defer tls.quic_direction_keys_clear(&keys)

	if err != nil {
		die(state, "quic keys")
		return false
	}

	send := event.direction == .Write
	dest := &state.hs.handshake_write if send else &state.hs.handshake_read
	one_rtt := event.level == .Application

	if one_rtt {
		dest = &state.hs.one_rtt_write if send else &state.hs.one_rtt_read
	}

	if quic.packet_keys_set_aes(
		dest,
		keys.key[:],
		keys.iv[:],
		keys.hp[:],
		keys.secret[:],
		one_rtt,
	) != .None {
		die(state, "install keys")
		return false
	}

	if event.level == .Handshake {
		state.have_handshake = true
		state.hs.have_handshake = true
	}

	if one_rtt {
		state.have_app = true
		state.hs.have_one_rtt = true
	}

	return true
}

live_queue_send :: proc(state: ^Live, level: Live_Level, bytes: []u8) -> bool {
	assert(state.handshake != nil)
	i := int(level)

	if state.send_n[i] > LIVE_CAP - len(bytes) {
		die(state, "send cap")
		return false
	}

	copy(state.crypto.send[i][state.send_n[i]:], bytes)
	state.send_n[i] += len(bytes)

	return true
}

live_send :: proc(state: ^Live) {
	if !live_timing_tick(state) {
		return
	}

	if state.timeout_closing {
		live_deadline_send(state)
		return
	}

	if state.dead || !state.installed || !state.have_peer {
		return
	}

	if state.adopted {
		live_send_application(state)
		return
	}

	handshake_ecn_tick(&state.handshake_ecn, transport_now(), 1000)

	if !state.validated {
		state.send_at[0] = 0
		state.send_at[1] = 0
	}

	// A validated peer is no longer sent the whole flight on every turn, so a
	// lost datagram must be recovered by a timer: with nothing new to send
	// and the handshake still open, the flight is sent again after flight_pto,
	// which doubles each time (RFC 9002 section 6.2). Acknowledged ranges are
	// not tracked; the client drops what it already has.
	now := transport_now()
	fresh := state.send_at[0] < state.send_n[0] || state.send_at[1] < state.send_n[1]

	if state.validated &&
	   !fresh &&
	   state.flight_at != 0 &&
	   now - state.flight_at >= state.flight_pto {
		if !state.handshake_seen {
			state.send_at[0] = 0
		}

		state.send_at[1] = 0
		state.flight_pto = min(state.flight_pto * 2, LIVE_FLIGHT_PTO_MAX)
		fresh = state.send_at[0] < state.send_n[0] || state.send_at[1] < state.send_n[1]
	}

	if fresh {
		state.flight_at = now

		if state.flight_pto == 0 {
			state.flight_pto = LIVE_FLIGHT_PTO
		}
	}

	budget := max(int) if state.validated else state.bytes_in * 3 - state.bytes_out

	if budget < 1200 {
		return
	}

	if state.send_at[0] < state.send_n[0] || state.ack_dirty[0] {
		datagram: [1200]u8
		n := live_seal_initial(state, datagram[:])

		if n < 0 {
			die(state, "initial seal")
			return
		}

		if !live_send_datagram(state, datagram[:n], &budget) {
			return
		}
	}

	for state.have_handshake &&
	    budget > 64 &&
	    (state.send_at[1] < state.send_n[1] || state.ack_dirty[1]) {
		datagram: [1200]u8
		n := live_seal_handshake(state, datagram[:], min(budget, 1200))

		if n < 0 {
			die(state, "handshake seal")
			return
		}

		if n == 0 || !live_send_datagram(state, datagram[:n], &budget) {
			break
		}

		if state.send_at[1] >= state.send_n[1] {
			break
		}
	}

	if !state.complete || !state.have_app {
		return
	}

	if !live_adopt(state) {
		return
	}

	live_send_application(state)

	return
}

live_send_datagram :: proc(state: ^Live, payload: []u8, budget: ^int) -> bool {
	if len(payload) == 0 || len(payload) > 1200 || len(payload) > budget^ {
		return false
	}

	view, _, decode_error := quic.packet_decode_v1(payload)

	if decode_error != .None {
		return false
	}

	level := 0

	if view.kind == .Handshake {
		level = 1
	}

	mark := handshake_ecn_mark(&state.handshake_ecn, level)
	wrote, werr := net.send_udp_ecn(state.socket, payload, state.peer, mark)

	// A full socket buffer is not this peer's failure (the socket is shared by
	// every peer of the listener): the datagram counts as lost, and the
	// handshake's loss recovery sends its content again.
	if werr == .Would_Block {
		return false
	}

	if werr != nil || wrote != len(payload) {
		die(state, "send")
		return false
	}

	handshake_ecn_sent(&state.handshake_ecn, level, state.next_pn[level] - 1, mark)
	quic.idle_sent(&state.idle, transport_now(), state.handshake_output_eliciting)

	if state.early_started {
		quic.idle_sent(&state.transport.idle, transport_now_us(), state.handshake_output_eliciting)
	}

	state.bytes_out += wrote
	budget^ -= wrote

	return true
}

live_seal_initial :: proc(state: ^Live, dst: []u8) -> int {
	frames: [1400]u8
	fn := handshake_ecn_write_ack(&state.handshake_ecn, 0, frames[:], &state.ack_win[0])

	if fn > 0 {
		state.ack_dirty[0] = false
	}

	room := 256
	chunk := min(room, state.send_n[0] - state.send_at[0])

	if chunk > 0 {
		fn += live_write_crypto(
			frames[fn:],
			u64(state.send_at[0]),
			state.crypto.send[0][state.send_at[0]:state.send_at[0] + chunk],
		)
	}

	target := 1200

	if len(dst) < target {
		return -1
	}

	n := live_seal_long(state, dst[:target], .Initial, frames[:fn], target)

	if n != target {
		return -1
	}

	state.send_at[0] += chunk
	state.next_pn[0] += 1

	return n
}

live_seal_handshake :: proc(state: ^Live, dst: []u8, budget: int) -> int {
	frames: [1200]u8
	fn := handshake_ecn_write_ack(&state.handshake_ecn, 1, frames[:], &state.ack_win[1])
	acknowledged := fn > 0
	chunk := min(900, state.send_n[1] - state.send_at[1])

	if chunk > 0 {
		fn += live_write_crypto(
			frames[fn:],
			u64(state.send_at[1]),
			state.crypto.send[1][state.send_at[1]:state.send_at[1] + chunk],
		)
	}

	if fn == 0 {
		return 0
	}

	n := live_seal_long(state, dst, .Handshake, frames[:fn], 0)

	if n < 0 {
		return -1
	}

	if n > budget || n > 1200 {
		return 0
	}

	// The acknowledgement is owed until a packet that carries it is committed.
	if acknowledged {
		state.ack_dirty[1] = false
	}

	state.send_at[1] += chunk
	state.next_pn[1] += 1

	return n
}

live_seal_long :: proc(
	state: ^Live,
	dst: []u8,
	kind: quic.Packet_Kind,
	frames: []u8,
	target: int,
) -> int {
	level := quic.Encryption_Level.Initial
	pn := state.next_pn[0]

	if kind == .Handshake {
		level = .Handshake
		pn = state.next_pn[1]
	}

	dcid_len := state.client_scid_len
	header_len := 7 + dcid_len + LIVE_SCID_LEN + LIVE_PN_LEN

	if kind == .Initial {
		header_len += 1
	}

	plain_len := len(frames)

	if target > 0 {
		length_width := 2
		header_len += length_width
		plain_len = target - header_len - 16

		if plain_len < len(frames) {
			return -1
		}

	} else {
		length_value := u64(LIVE_PN_LEN + plain_len + 16)
		width := 1

		if length_value >= 64 {
			width = 2
		}

		header_len += width
	}

	total := header_len + plain_len + 16

	if target > 0 && total != target {
		return -1
	}

	if total > len(dst) {
		return -1
	}

	plain: [2048]u8

	if plain_len > len(plain) {
		return -1
	}

	copy(plain[:len(frames)], frames)
	packet: [4096]u8
	hn, _, herr := quic.long_header_encode_v1(
		packet[:],
		{
			kind = kind,
			destination_id = state.client_scid[:dcid_len],
			source_id = state.scid[:],
			packet_number = u32(pn),
			packet_number_length = LIVE_PN_LEN,
			ciphertext_length = u64(plain_len + 16),
		},
	)

	if herr != .None || hn != header_len {
		return -1
	}

	sealed, serr := quic.handshake_payload_seal(
		&state.hs,
		packet[hn:],
		packet[:hn],
		plain[:plain_len],
		level,
		pn,
	)

	if serr != .None || sealed != plain_len + 16 {
		return -1
	}

	if quic.handshake_header_protection_apply(&state.hs, packet[:total], level, dcid_len) != .None {
		return -1
	}

	copy(dst[:total], packet[:total])
	state.handshake_output_eliciting = frames_eliciting(frames)

	return total
}

live_write_ack :: proc(dst: []u8, w: ^Ack_Window) -> int {
	if !w.have || w.bits == 0 || len(dst) < 8 {
		return 0
	}

	hi := -1

	for i := 63; i >= 0; i -= 1 {
		if w.bits & (u64(1) << uint(i)) != 0 {
			hi = i
			break
		}
	}

	if hi < 0 {
		return 0
	}

	lo := hi

	for lo > 0 && w.bits & (u64(1) << uint(lo - 1)) != 0 {
		lo -= 1
	}

	largest := w.base + u64(hi)
	first := u64(hi - lo)
	dst[0] = 0x02
	at := 1
	n, err := quic.varint_encode(dst[at:], largest)

	if err != .None {
		return 0
	}

	at += n
	n, err = quic.varint_encode(dst[at:], 0)

	if err != .None {
		return 0
	}

	at += n
	n, err = quic.varint_encode(dst[at:], 0)

	if err != .None {
		return 0
	}

	at += n
	n, err = quic.varint_encode(dst[at:], first)

	if err != .None {
		return 0
	}

	return at + n
}

live_write_crypto :: proc(dst: []u8, offset: u64, data: []u8) -> int {
	dst[0] = 0x06
	at := 1
	n, _ := quic.varint_encode(dst[at:], offset)
	at += n
	n, _ = quic.varint_encode(dst[at:], u64(len(data)))
	at += n
	copy(dst[at:], data)

	return at + len(data)
}

live_read_var :: proc(src: []u8, at: ^int) -> (u64, bool) {
	if at^ < 0 || at^ > len(src) {
		return 0, false
	}

	value, n, err := quic.varint_decode(src[at^:])

	if err != .None {
		return 0, false
	}

	at^ += n

	return value, true
}

live_skip_ack :: proc(src: []u8, ecn: bool) -> int {
	at := 0

	if _, ok := live_read_var(src, &at); !ok {
		return -1
	}

	if _, ok := live_read_var(src, &at); !ok {
		return -1
	}

	count, ok := live_read_var(src, &at)

	if !ok || count > 64 {
		return -1
	}

	if _, ok = live_read_var(src, &at); !ok {
		return -1
	}

	for _ in 0 ..< int(count) {
		if _, ok = live_read_var(src, &at); !ok {
			return -1
		}

		if _, ok = live_read_var(src, &at); !ok {
			return -1
		}
	}

	if ecn {
		if _, ok = live_read_var(src, &at); !ok {
			return -1
		}

		if _, ok = live_read_var(src, &at); !ok {
			return -1
		}

		if _, ok = live_read_var(src, &at); !ok {
			return -1
		}
	}

	return at
}

// A peer's CONNECTION_CLOSE authenticated by the transport. Transport
// NO_ERROR and H3_NO_ERROR are the peer finishing, not a fault.
live_peer_closed :: proc(state: ^Live, code: u64, application: bool) {
	if state.dead {
		return
	}

	state.reason = fmt.bprintf(state.reason_buf[:], "peer close %d", code)
	state.graceful =
		(!application && code == 0) ||
		(application && code == u64(Error_Code.H3_No_Error))
	state.dead = true
}

live_close_reason :: proc(state: ^Live, src: []u8, app: bool) {
	at := 0
	code, ok := live_read_var(src, &at)

	if !ok {
		die(state, "peer close")
		return
	}

	if !app {
		if _, ok = live_read_var(src, &at); !ok {
			die_num(state, "peer close", code)
			return
		}
	}

	n, ok2 := live_read_var(src, &at)
	reason := ""

	if ok2 && n <= 80 && at + int(n) <= len(src) {
		reason = string(src[at:at + int(n)])
	}

	state.reason = fmt.bprintf(state.reason_buf[:], "peer close %d %s", code, reason)
	// Transport NO_ERROR and H3_NO_ERROR are the peer finishing, not a fault.
	state.graceful = (!app && code == 0) || (app && code == 0x0100)
	state.dead = true
}

// The slot of stream id, claiming a free one when it has none (nil when none
// is free).
live_in_stream :: proc(state: ^Live, id: u64) -> ^In_Stream {
	slot, _ := live_slot_claim(state, id)

	return slot
}

// live_in_stream, and when it gives no slot, whether the page pool was empty
// (exhausted): the listener's memory, not the connection's streams, ran out.
live_slot_claim :: proc(state: ^Live, id: u64) -> (slot: ^In_Stream, exhausted: bool) {
	if found := live_slot_find(state, id); found != nil {
		return found, false
	}

	// The lowest free slot of a page held, else the first slot of the first
	// page not held; none when the connection has its most streams.
	index := -1

	for p in 0 ..< LIVE_SLOT_PAGES {
		if live_slot_page(state, p) == nil {
			if index < 0 {
				index = p * LIVE_SLOT_PAGE
			}

			continue
		}

		if state.slot_used[p] != max(u8) {
			index = p * LIVE_SLOT_PAGE + int(intrinsics.count_trailing_zeros(~state.slot_used[p]))
			break
		}
	}

	if index < 0 {
		return nil, false
	}

	if live_slot_page(state, index / LIVE_SLOT_PAGE) == nil {
		page := live_slot_page_take(state)

		if page == nil {
			return nil, true
		}

		state.in_pages[index / LIVE_SLOT_PAGE] = page
	}

	slot, _ = live_slot_at(state, index)
	assert(!slot.used)
	slot^ = { used = true, id = id }
	state.slot_used[index / LIVE_SLOT_PAGE] |= 1 << u8(index % LIVE_SLOT_PAGE)
	live_slot_index(state, id, index)

	if live_slot_open(slot) {
		state.open_requests += 1
	}

	return slot, false
}

// Slots a page of a connection's streams holds, and its pages.
LIVE_SLOT_PAGE :: 8
LIVE_SLOT_PAGES :: LIVE_STREAMS / LIVE_SLOT_PAGE
#assert(LIVE_STREAMS % LIVE_SLOT_PAGE == 0)

Live_Slot_Page :: [LIVE_SLOT_PAGE]In_Stream

// Page p of the connection's slots, nil when it is not held.
live_slot_page :: proc(state: ^Live, p: int) -> ^Live_Slot_Page {
	return &state.in_first if p == 0 else state.in_pages[p]
}

// The slot at index, and whether its page is held.
live_slot_at :: proc(state: ^Live, index: int) -> (^In_Stream, bool) {
	page := live_slot_page(state, index / LIVE_SLOT_PAGE)

	if page == nil {
		return nil, false
	}

	return &page[index % LIVE_SLOT_PAGE], true
}

// Frees every slot's storage and every page of slots, in use or not: the
// connection ends, or a test is done with it.
live_slots_free :: proc(state: ^Live) {
	for &slot in state.in_first {
		live_slot_free(state, &slot)
	}

	for &page in state.in_pages[1:] {
		if page == nil {
			continue
		}

		for &slot in page {
			live_slot_free(state, &slot)
		}

		live_slot_page_give(state, page)
		page = nil
	}
}

// The slot at index, nil when its page is not held.
live_slot :: proc(state: ^Live, index: int) -> ^In_Stream {
	slot, _ := live_slot_at(state, index)

	return slot
}

// Gives back the receive buffers of the peer's unidirectional streams that
// hold no part of a frame (their control and QPACK streams, idle most of a
// connection's life): the next octets on one take a buffer again
// (live_slot_buffer). Called where a quiet connection is passed by.
live_slot_buffers_settle :: proc(state: ^Live) {
	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(state, slot_at) or_continue

		if !slot.used || slot.id & 2 == 0 || slot.buf == nil || slot.parsed != slot.contig {
			continue
		}

		wiped_delete(slot.buf, live_allocator(state))
		slot.buf = nil
		slot.parsed, slot.contig = 0, 0
	}
}

// Gives back the pages none of whose slots is in use, their slots' storage
// first. Called where nothing holds a slot: a connection passed by as
// quiet, and its close.
live_slot_pages_settle :: proc(state: ^Live) {
	for &page in state.in_pages[1:] {
		if page == nil {
			continue
		}

		in_use := false

		for &slot in page {
			in_use ||= slot.used
		}

		if in_use {
			continue
		}

		for &slot in page {
			live_slot_free(state, &slot)
		}

		live_slot_page_give(state, page)
		page = nil
	}
}

// The bytes of a slot page in a page pool (Live_Config.page_pool): a whole
// number of budget.BLOCK_ALIGNMENT.
SLOT_PAGE_BYTES ::
	(size_of(Live_Slot_Page) + budget.BLOCK_ALIGNMENT - 1) &~ (budget.BLOCK_ALIGNMENT - 1)

// A page of slots, none in use: from the page pool (Live_Config.page_pool),
// or without one from the connection's allocator. nil when the pool is empty
// or the allocator refused.
live_slot_page_take :: proc(state: ^Live) -> ^Live_Slot_Page {
	pool := state.config.page_pool

	if pool == nil {
		page, _ := new(Live_Slot_Page, live_allocator(state))

		return page
	}

	assert(pool.block_bytes >= SLOT_PAGE_BYTES)
	block, error := budget.block_take(pool)

	if error != nil {
		return nil
	}

	// A page of slots none in use is all zero. The pool's own pages come back
	// wiped (live_slot_page_give) but for its link word; a pool over memory
	// that was never zeroed, or a block one of its takers left, would hold
	// anything: zeroed whole, the page is exact whatever the pool.
	page := cast(^Live_Slot_Page)block
	intrinsics.mem_zero(block, size_of(Live_Slot_Page))
	assert(!page[0].used)
	assert(!page[LIVE_SLOT_PAGE - 1].used)
	return page
}

// Gives a page of slots back, wiped: each slot was freed and cleared, and
// none holds a peer's octets after.
live_slot_page_give :: proc(state: ^Live, page: ^Live_Slot_Page) {
	pool := state.config.page_pool

	if pool == nil {
		wiped_free(page, live_allocator(state))
		return
	}

	crypto.zero_explicit(page, size_of(Live_Slot_Page))
	budget.block_give(pool, cast([^]u8)page)
}

// The slot of stream id by a scan, claiming none: what live_slot_find must
// find (tests).
live_in_stream_scan :: proc(state: ^Live, id: u64) -> ^In_Stream {
	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(state, slot_at) or_continue

		if slot.used && slot.id == id {
			return slot
		}
	}

	return nil
}

// Gives a slot back: it leaves the index.
live_slot_clear :: proc(state: ^Live, slot: ^In_Stream) {
	if live_slot_open(slot) {
		state.open_requests -= 1
		assert(state.open_requests >= 0)
	}

	if slot.used {
		index := live_slot_unindex(state, slot.id)
		state.slot_used[index / LIVE_SLOT_PAGE] &~= 1 << u8(index % LIVE_SLOT_PAGE)
	}

	slot^ = {}
}

// Whether slot holds a request of the peer that the application has not
// released (Live.open_requests).
live_slot_open :: proc(slot: ^In_Stream) -> bool {
	return slot.used && slot.id & 3 == 0 && !slot.released
}

// Ids are scattered over the table (Fibonacci hashing: the high half of the
// id times 2^64 over the golden ratio). A peer's open streams are runs of
// consecutive ids; were they placed side by side, the table would hold one
// long run of entries, and each removal (live_slot_unindex) would walk the
// rest of it. Scattered at most half full, a run of entries is short.
live_slot_hash :: proc(id: u64) -> int {
	return int(((id * 0x9e3779b97f4a7c15) >> 32) % LIVE_SLOT_INDEX)
}

live_slot_find :: proc(state: ^Live, id: u64) -> ^In_Stream {
	at := live_slot_hash(id)

	for _ in 0 ..< LIVE_SLOT_INDEX {
		entry := state.slot_index[at]

		if entry.slot == 0 {
			return nil
		}

		if entry.id == id {
			slot, _ := live_slot_at(state, int(entry.slot) - 1)

			return slot
		}

		at = (at + 1) % LIVE_SLOT_INDEX
	}

	return nil
}

live_slot_index :: proc(state: ^Live, id: u64, index: int) {
	at := live_slot_hash(id)

	for state.slot_index[at].slot != 0 {
		at = (at + 1) % LIVE_SLOT_INDEX
	}

	state.slot_index[at] = { id = id, slot = u16(index + 1) }
}

// Removes id and moves back the entries after it that its place would leave
// unreachable (backward-shift deletion), so a lookup still stops at the
// first empty entry.
live_slot_unindex :: proc(state: ^Live, id: u64) -> int {
	at := live_slot_hash(id)

	for state.slot_index[at].slot != 0 && state.slot_index[at].id != id {
		at = (at + 1) % LIVE_SLOT_INDEX
	}

	assert(state.slot_index[at].slot != 0)
	index := int(state.slot_index[at].slot) - 1

	next := at

	for {
		next = (next + 1) % LIVE_SLOT_INDEX

		if state.slot_index[next].slot == 0 {
			break
		}

		home := live_slot_hash(state.slot_index[next].id)
		stays := (at < home && home <= next) if at <= next else (at < home || home <= next)

		if !stays {
			state.slot_index[at] = state.slot_index[next]
			at = next
		}
	}

	state.slot_index[at] = {}

	return index
}

live_h3_stream :: proc(state: ^Live, slot: ^In_Stream) -> bool {
	if slot.discard {
		slot.parsed = slot.contig
		return true
	}

	if slot.id % 4 >= 2 {
		if !slot.opened {
			class, _, consumed, error := uni_preamble(slot.buf[slot.parsed:slot.contig])

			if error == .Need_Input {
				return true
			}

			if error != nil {
				die_h3(state, "uni", error, .None)
				return false
			}

			if accept, accept_scope := uni_accept(&state.ends, class); accept != nil {
				die_h3(state, "uni accept", accept, accept_scope)
				return false
			}

			slot.class = class
			slot.msg.class = class
			slot.parsed += consumed
			slot.opened = true

			if class == .Push {
				die_h3(state, "client push stream", connection_error(.H3_Stream_Creation_Error))
				return false
			}

			// An unknown or reserved type: reading is aborted with
			// H3_STREAM_CREATION_ERROR (RFC 9114 section 6.2), so the peer
			// stops sending and the slot goes back at the next recycle
			// instead of waiting for the peer's FIN.
			if class == .Grease {
				_ = quic.stop_sending_with_error(
					&state.transport,
					slot.id,
					u64(Error_Code.H3_Stream_Creation_Error),
				)
				slot.discard = true
			}
		}

		if slot.discard {
			slot.parsed = slot.contig
			return true
		}

		if slot.fin {
			die_h3(state, "critical stream closed", connection_error(.H3_Closed_Critical_Stream))
			return false
		}

		for slot.parsed < slot.contig {
			rest := slot.buf[slot.parsed:slot.contig]

			if slot.class == .Encoder {
				n, error, scope := qpack_feed_encoder(
					&state.qpack,
					&state.dec,
					&state.decoder,
					rest,
				)

				if error != nil {
					die_h3(state, "encoder stream", error, scope)
					return false
				}

				slot.parsed += n

				if n == 0 {
					return true
				}

				continue
			}

			if slot.class == .Decoder {
				n, error, scope := qpack_feed_decoder(&state.qpack, &state.enc, rest)

				if error != nil {
					die_h3(state, "decoder stream", error, scope)
					return false
				}

				slot.parsed += n

				if n == 0 {
					return true
				}

				continue
			}

			if slot.class != .Control {
				return true
			}

			// Unknown frames are skipped as they arrive, whatever their size;
			// frame_remaining holds what is left of the one being skipped.
			frame, consumed, whole, error, scope := control_next(
				rest,
				&slot.msg,
				.Client,
				&slot.frame_remaining,
			)

			if error == .Need_Input {
				return true
			}

			if error != nil {
				return server_control_failure(state, error, scope)
			}

			slot.parsed += consumed

			if !whole {
				continue
			}

			if frame.type == FRAME_MAX_PUSH_ID {
				if e, e_scope := max_push_id_receive(&state.ends, frame.payload); e != nil {
					return server_control_failure(state, e, e_scope)
				}
			}

			if frame.type == FRAME_GOAWAY {
				if !server_goaway_frame(state, frame.payload) {
					return false
				}
			}

			if frame.type == FRAME_SETTINGS {
				settings: [MAX_SETTINGS]Setting
				count, decoded, decoded_scope := settings_decode(frame.payload, settings[:])

				if decoded != nil {
					die_h3(state, "settings", decoded, decoded_scope)
					return false
				}

				peer, applied, applied_scope := settings_apply(settings[:count])

				if applied != nil {
					die_h3(state, "settings apply", applied, applied_scope)
					return false
				}

				if e, e_scope := qpack_peer_settings(
					&state.qpack,
					&state.enc,
					&state.encoder,
					peer,
				);
				   e != nil {
					die_h3(state, "qpack settings", e, e_scope)
					return false
				}
			}
		}

		return true
	}

	return live_request_frames(state, slot)
}

live_parse_params :: proc(state: ^Live, src: []u8) {
	at := 0

	for at < len(src) {
		id, ok := live_read_var(src, &at)

		if !ok {
			break
		}

		length, lok := live_read_var(src, &at)

		if !lok || at + int(length) > len(src) {
			break
		}

		value := src[at:at + int(length)]
		at += int(length)
		integer, n, err := quic.varint_decode(value)
		whole := err == .None && n == len(value)

		switch id {
		case 0x01:
			state.peer_idle_ms = integer
			_ = quic.idle_configure(
				&state.idle,
				idle_config_ms(state.config.idle),
				integer,
				transport_now(),
			)
		case 0x03:
			if whole {
				state.peer_max_udp_payload = integer
			}
		case 0x0b:
			state.peer_ack_delay_ms = integer
		case 0x0a:
			if whole {
				state.peer_ack_delay_exponent = integer
			}
		case 0x04:
			if whole {
				state.peer_max_data = integer
			}
		case 0x05:
			if whole {
				state.peer_bidi_local = integer
			}
		case 0x07:
			if whole {
				state.peer_uni = integer
			}
		case 0x09:
			if whole {
				state.peer_uni_streams = integer
			}
		case 0x0c:
			if len(value) != 0 {
				die(state, "disable migration")
				return
			}

			state.peer_disables_migration = true
		case 0x0e:
			if !whole || integer < 2 {
				die(state, "active cid limit")
				return
			}

			state.peer_active_cid = integer
		}
	}

	state.limits_set = true
}

live_put_param :: proc(dst: []u8, at: ^int, id: u64, value: []u8) {
	n, _ := quic.varint_encode(dst[at^:], id)
	at^ += n
	n, _ = quic.varint_encode(dst[at^:], u64(len(value)))
	at^ += n
	copy(dst[at^:], value)
	at^ += len(value)
}

live_put_param_int :: proc(dst: []u8, at: ^int, id, value: u64) {
	tmp: [8]u8
	n, _ := quic.varint_encode(tmp[:], value)
	live_put_param(dst, at, id, tmp[:n])
}

// Flow-control and idle parameters both endpoints advertise; only the stream
// counts differ.
live_put_limits :: proc(dst: []u8, at: ^int, local_idle_ms, bidi_streams, uni_streams: u64) {
	live_put_param_int(dst, at, 0x01, local_idle_ms)
	live_put_param_int(dst, at, 0x03, RECEIVE_DATAGRAM_CAP)
	live_put_param_int(dst, at, 0x04, RECEIVE_CONNECTION_WINDOW)
	live_put_param_int(dst, at, 0x05, RECEIVE_STREAM_WINDOW)
	live_put_param_int(dst, at, 0x06, RECEIVE_STREAM_WINDOW)
	live_put_param_int(dst, at, 0x07, RECEIVE_STREAM_WINDOW)
	live_put_param_int(dst, at, 0x08, bidi_streams)
	live_put_param_int(dst, at, 0x09, uni_streams)
	live_put_param_int(dst, at, 0x0e, 4)
}

live_transport_parameters :: proc(
	dst, odcid, scid: []u8,
	local_idle_ms: u64 = 30000,
	request_streams: u64 = SERVER_REQUEST_STREAM_LIMIT,
) -> int {
	at := 0
	live_put_param(dst, &at, 0x00, odcid)
	live_put_limits(dst, &at, local_idle_ms, request_streams, PEER_UNI_STREAMS)
	live_put_param(dst, &at, 0x0f, scid)

	return at
}

live_quic_level :: proc(level: Live_Level) -> quic.Encryption_Level {
	switch level {
	case .Initial:
		return .Initial
	case .Handshake:
		return .Handshake
	case .Application:
		return .One_RTT
	}

	return .Initial
}

live_tls_level :: proc(level: Live_Level) -> tls.Server_Handshake_Level {
	switch level {
	case .Initial:
		return .Initial
	case .Handshake:
		return .Handshake
	case .Application:
		return .Application
	}

	return .Initial
}

live_level_from_tls :: proc(level: tls.Server_Handshake_Level) -> Live_Level {
	switch level {
	case .Initial:
		return .Initial
	case .Handshake:
		return .Handshake
	case .Application:
		return .Application
	}

	return .Initial
}

// Each peer owns independent TLS, QUIC, QPACK, request and producer state.
// What an idle, established connection may hold: IDLE_CONNECTION_BYTES plus
// IDLE_CONNECTION_TABLE_FACTOR times its QPACK table capacity (its two
// dynamic tables). Derived from the state such a connection cannot give up
// (keys, connection ids, recovery, its six unidirectional streams and QPACK
// state, 12,115 bytes) and a quarter for allocator rounding and
// fragmentation; plans/h3-100k-connections.md has the budget.
IDLE_CONNECTION_BYTES :: 16 * 1024
IDLE_CONNECTION_TABLE_FACTOR :: 5

// The connections a listener holds when max_connections is zero, and the
// most it may be given. Its table grows as they come, up to the limit, and
// refuses the rest; a slot is an i32 in its lists.
LISTENER_CONNECTIONS :: 32
MAX_LISTENER_CONNECTIONS :: 1 << 20
// The UDP receive buffer a listener asks for when receive_buffer_bytes is
// zero, the largest it may ask for, and the value that leaves the system's
// default. Clients and pool lanes take the same values under the general
// names RECEIVE_BUFFER, RECEIVE_BUFFER_MAX and RECEIVE_BUFFER_OFF.
LISTENER_RECEIVE_BUFFER :: 4 * 1024 * 1024
LISTENER_RECEIVE_BUFFER_MAX :: 1024 * 1024 * 1024
LISTENER_RECEIVE_BUFFER_OFF :: -1
// The HTTP/3 server. The QUIC listener (the UDP socket, the connection-id
// table, Retry, version negotiation and the stateless reset) is ln. This
// server keeps the handler and one Live per accepted connection.
Server :: struct {
	using ln:    quic.Listener,
	config:      Live_Config,
	// Datagrams the consecutive receives just made gave (Live.phase_hold),
	// and whether they hold the timers of the connections they reach
	// (live_hold): every connection in the ready set has that hold, every
	// other none.
	receive_run: int,
	hold:        bool,
	// The ready set: the connections server_service and listener_next_due
	// look at, as a queue of slots (ready, each slot at most once: queued).
	// A connection enters it with a datagram, a mark (listener_mark), its
	// admission or its due time, and leaves it when a pass finds nothing for
	// it to do until its next due time (live_service_skips); that time then
	// waits in due, a min-heap, so a listener holding many quiet connections
	// walks none of them for a datagram of another. A pass takes the queue
	// as serving and services it while the next fills.
	scheduled:   bool,
	ready:       [dynamic]i32,
	serving:     [dynamic]i32,
	queued:      []bool,
	due:         [dynamic]Server_Due,
	// Each connection's slot in peers by its serial (listener_mark).
	by_serial:   map[u64]int,
	// server_service's passes, and the connections they visited.
	passes:      u64,
	visits:      u64,
}

// When the connection in slot index, out of the ready set, is due again.
// Each such connection has one entry, and knows where (Live.due_at): it is
// taken out when the connection enters the set or leaves the listener.
Server_Due :: struct {
	at:    i64,
	index: int,
}

// The Live an accepted connection belongs to. The listener stores the QUIC
// connection, which is Live's first field; accept also sets user.
live_of :: proc(c: ^quic.Server_Conn) -> ^Live {
	if c == nil {
		return nil
	}

	if c.user != nil {
		return cast(^Live)c.user
	}

	return cast(^Live)c
}

listener_occupied :: proc(s: ^Server) -> int {
	return quic.listener_occupied(&s.ln)
}

listener_address_count :: proc(s: ^Server, from: net.Endpoint) -> int {
	return quic.listener_address_count(&s.ln, from)
}

listener_address_victim :: proc(s: ^Server, from: net.Endpoint) -> int {
	return quic.listener_address_victim(&s.ln, from)
}

listener_unvalidated :: proc(s: ^Server) -> int {
	return quic.listener_unvalidated(&s.ln)
}

listener_pressed :: proc(s: ^Server) -> bool {
	return quic.listener_pressed(&s.ln)
}

// Whether the connection has a request in flight: a request stream with a
// slot that was not released, request octets the transport holds unread, or
// a response the transport still holds (octets not acknowledged, a FIN or a
// reset not acknowledged: what server_shutdown_progress waits for). A
// response is not done when its FIN is handed to the transport, which may
// hold a whole stream window of it.
live_requests_in_flight :: proc(s: ^Live) -> bool {
	if s.open_requests > 0 {
		return true
	}

	if !s.adopted && !s.early_started {
		return false
	}

	for slot in quic.used_records(&s.transport) {
		b := &s.transport.bufs[slot]

		if b.id & 3 != 0 {
			continue
		}

		if b.n > 0 || b.fin && !b.fin_acked || b.reset && !b.reset_acked {
			return true
		}

		if !b.want_stop && !b.recv_reset && (b.recv_n > 0 || b.recv_held > 0) {
			return true
		}
	}

	return false
}

listener_evict_candidate :: proc(s: ^Server, newcomer_validated: bool = true) -> int {
	return quic.listener_evict_candidate(&s.ln, newcomer_validated)
}

// Tells a newcomer that proved its address (a Retry token) that it is refused,
// with CONNECTION_CLOSE at the Initial level, so it need not wait for its
// deadline. Nothing is allocated (quic.listener_refuse_stateless), and the
// refusals a listener sends are rate limited; unproven senders are refused in
// silence. Before, a connection's whole state (about 870 KB) was built and
// freed to send each refusal, at the table's or the handshake cap's limit.
listener_refuse :: proc(s: ^Server, packet: []u8, from: net.Endpoint) {
	_ = quic.listener_refuse_stateless(&s.ln, packet, from)
}

// The listener counted the eviction and nils the slot. An established
// connection is told it is over with H3_NO_ERROR (it had no request open).
server_evict :: proc(user: rawptr, conn: ^quic.Server_Conn) {
	p := live_of(conn)

	if p == nil {
		return
	}

	server_ready_forget(cast(^Server)user, p)

	if !p.dead && p.adopted {
		live_goaway_now(p)
		live_close_notify(p, .H3_No_Error)
		_ = udp_flush(p.socket, &p.pending_output)
	}

	live_close(p)
	free(p)
}

// Queues GOAWAY with the first stream ID this connection has not processed
// and sends it at once, ahead of a CONNECTION_CLOSE that follows: a client
// learns which of its requests it may retry elsewhere (RFC 9114 section 5.2).
live_goaway_now :: proc(p: ^Live) {
	if !live_begin_shutdown(p) || !goaway_write_pending(&p.shutdown, .Server, &p.control) {
		return
	}

	// The close follows at once, so the real boundary does not wait a PTO
	// behind the first GOAWAY (live_goaway_tick).
	p.shutdown.final_at = 0

	if !live_goaway_tick(p, transport_now()) { return }
	if !goaway_write_pending(&p.shutdown, .Server, &p.control) { return }

	live_write_out(p, &p.control)
	packet: [1200]u8

	for _ in 0 ..< 4 {
		n, to, e := application_pump(
			&p.transport,
			p.migration_ready,
			p.peer,
			transport_now_us(),
			packet[:],
		)

		if e != .None || n == 0 {
			break
		}

		if !udp_submit(
			p.socket,
			&p.pending_output,
			packet[:n],
			to,
			quic.output_ecn(&p.transport),
			&p.transport,
		) {
			break
		}
	}
}

server_install :: proc(s: ^Server) {
	s.hooks = {
		user = s,
		may_admit = server_may_admit,
		release_reservation = server_release,
		accept = server_accept,
		evict = server_evict,
		bound = server_bound,
		ingest = server_ingest,
		refuse = server_refuse,
		close_refused = server_close_refused,
		service = server_service,
		in_flight = server_in_flight,
		authenticated = initial_datagram_authenticated,
		admit_retry = retry_admit,
		reset_terminal = server_reset_terminal,
		receive = udp_receive_many,
		received = server_received,
		grow = server_grow,
	}
}

server_received :: proc(user: rawptr, consumed: bool) {
	s := cast(^Server)user
	s.receive_run = s.receive_run + 1 if consumed else 0
	hold := consumed && s.receive_run <= PHASE_RECEIVE_BACKLOG

	// Only the connections in the ready set have the hold: a datagram or a
	// pass gives it to each connection it reaches (server_ingest,
	// server_service), and one leaving the set drops it.
	if !s.scheduled {
		// A Server stepped without listen has no set: every connection has
		// the hold.
		for c in s.peers {
			quic.listener_table_visit()
			if p := live_of(c); p != nil {
				live_hold(p, hold)
			}
		}

	} else if s.hold != hold {
		for i in s.ready {
			if p := live_of(s.peers[i]); p != nil {
				live_hold(p, hold)
			}
		}
	}

	s.hold = hold
}

// Puts the connection in its listener's ready set, its due entry out of the
// due heap.
server_ready_enter :: proc(p: ^Live) {
	s := p.server

	if s == nil || !s.scheduled {
		return
	}

	i := p.conn.index
	assert(i >= 0 && i < len(s.peers))
	server_due_remove(s, p)

	if !s.queued[i] {
		s.queued[i] = true
		// Reserved for every slot by server_grow.
		assert(len(s.ready) < cap(s.ready))
		append(&s.ready, i32(i))
	}
}

// Takes the connection out of the ready set: nothing is due for it before
// next_due_us, when the due heap gives it back.
server_ready_leave :: proc(s: ^Server, p: ^Live) {
	// A Server stepped without listen has no set: every connection stays
	// in it.
	if !s.scheduled {
		return
	}

	live_hold(p, false)
	server_due_push(s, p)
}

// The connection leaves its listener: out of the serial map and the due
// heap. Its slot's place in the ready queue, if it has one, is passed by
// when the slot is empty.
server_ready_forget :: proc(s: ^Server, p: ^Live) {
	delete_key(&s.by_serial, p.serial)

	if s.scheduled {
		server_due_remove(s, p)
	}
}

when ODIN_TEST {
	// Entries the due heap moved on this thread: tests bound a push's cost.
	@(thread_local)
	due_moves: int
}

// The connection in slot i is in the ready set: queued, or being serviced
// and not out of it (it has no due entry).
server_ready_has :: proc(s: ^Server, i: int) -> bool {
	p := live_of(s.peers[i])

	return s.scheduled && p != nil && (s.queued[i] || p.due_at == 0)
}

// Every connection enters the ready set: something that no datagram or
// mark tells of may have changed any of them (a drain).
server_ready_all :: proc(s: ^Server) {
	for c in s.peers {
		quic.listener_table_visit()
		if p := live_of(c); p != nil {
			server_ready_enter(p)
		}
	}
}

server_due_push :: proc(s: ^Server, p: ^Live) {
	assert(p.due_at == 0, "a connection has one due entry")
	// Reserved for the table's slots by server_grow.
	assert(len(s.due) < cap(s.due), "the due heap grows with the table only")
	append(&s.due, Server_Due{ at = p.next_due_us, index = p.conn.index })
	p.due_at = len(s.due)
	server_due_up(s, len(s.due) - 1)
}

// Takes the connection's entry out of the due heap, if it has one: the last
// entry takes its place and moves up or down to where it belongs.
server_due_remove :: proc(s: ^Server, p: ^Live) {
	if p.due_at == 0 {
		return
	}

	i := p.due_at - 1
	p.due_at = 0
	last := pop(&s.due)

	if i < len(s.due) {
		server_due_set(s, i, last)
		server_due_up(s, i)
		server_due_down(s, i)
	}
}

// The entries the due heap holds at most for a table of size slots: one for
// each connection out of the ready set.
server_due_bound :: proc(size: int) -> int {
	return size
}

// The bytes the connection table and the schedule that grows with it hold
// (quic.listener_table_bytes, server_grow). They grow with the most
// connections the listener held, and stay.
listener_table_bytes :: proc(s: ^Server) -> int {
	n := quic.listener_table_bytes(&s.ln) + len(s.queued)
	n += (cap(s.ready) + cap(s.serving)) * size_of(i32) + cap(s.due) * size_of(Server_Due)

	if cap(s.by_serial) > 0 {
		n += int(runtime.map_total_allocation_size_from_value(s.by_serial))
	}

	return n
}

// The table grows to size slots (quic.Listener_Hooks.grow): the ready
// queue, its flags, the due heap and the serial map grow with it, so none
// of them allocates between grows. False when the allocator refused; what
// grew stays, sized for the larger table.
server_grow :: proc(user: rawptr, size: int) -> bool {
	s := cast(^Server)user

	if !s.scheduled {
		return true
	}

	if size > len(s.queued) {
		queued, error := make([]bool, size, s.allocator)

		if error != nil {
			return false
		}

		copy(queued, s.queued)
		delete(s.queued, s.allocator)
		s.queued = queued
	}

	if reserve(&s.ready, size) != nil { return false }
	if reserve(&s.serving, size) != nil { return false }
	if reserve(&s.due, server_due_bound(size)) != nil { return false }
	if reserve(&s.by_serial, server_serial_capacity(size)) != nil { return false }

	return true
}

// The capacity a map needs to hold n entries without growing: the runtime
// grows a map once it is three quarters full.
server_serial_capacity :: proc(n: int) -> int {
	return n * 4 / 3 + 2
}

// Moves every connection whose due time came back into the ready set.
server_due_take :: proc(s: ^Server, now: i64) {
	for len(s.due) > 0 && s.due[0].at <= now {
		server_ready_enter(live_of(s.peers[s.due[0].index]))
	}
}

// The earliest due time out of the ready set.
server_due_earliest :: proc(s: ^Server) -> (at: i64, ok: bool) {
	if len(s.due) == 0 {
		return 0, false
	}

	return s.due[0].at, true
}

// Puts entry at place i of the due heap, and tells its connection.
server_due_set :: proc(s: ^Server, i: int, entry: Server_Due) {
	s.due[i] = entry
	live_of(s.peers[entry.index]).due_at = i + 1

	when ODIN_TEST {
		due_moves += 1
	}
}

server_due_up :: proc(s: ^Server, at: int) {
	i := at

	for i > 0 {
		parent := (i - 1) / 2

		if s.due[parent].at <= s.due[i].at {
			break
		}

		child := s.due[i]
		server_due_set(s, i, s.due[parent])
		server_due_set(s, parent, child)
		i = parent
	}
}

server_due_down :: proc(s: ^Server, at: int) {
	i := at

	for {
		least := i
		left, right := 2 * i + 1, 2 * i + 2

		if left < len(s.due) && s.due[left].at < s.due[least].at { least = left }
		if right < len(s.due) && s.due[right].at < s.due[least].at { least = right }
		if least == i { break }

		entry := s.due[i]
		server_due_set(s, i, s.due[least])
		server_due_set(s, least, entry)
		i = least
	}
}

server_may_admit :: proc(user: rawptr, reserved: ^bool) -> bool {
	return listener_may_admit(cast(^Server)user, reserved)
}

server_release :: proc(user: rawptr, reserved: bool) {
	listener_release_reservation(cast(^Server)user, reserved)
}

// Allocates the Live and prepares its handshake. Nil means it could not: an
// allocation failure has released the reservation, and a failed prepare has
// closed the Live, which releases a reservation it was holding.
server_accept :: proc(
	user: rawptr,
	admission: quic.Retry_Admission,
	relaxed,
	reserved: bool,
) -> ^quic.Server_Conn {
	s := cast(^Server)user
	p, allocation := new(Live)

	if allocation != nil {
		listener_release_reservation(s, reserved)
		return nil
	}

	p.conn.user = p
	p.server = s
	p.handshake_held = reserved
	p.cid_shard = quic.listener_cid_shard(&s.ln)
	p.config = s.config
	p.release_reason = .Connection
	p.config.endpoint.port = 0

	// A newcomer that answered the listener's own Retry completes it against
	// the same key.
	if admission.validated && s.config.retry == nil {
		p.config.retry = &s.auto_retry
	}

	if relaxed {
		// Admitted unchallenged: the peer must not issue a Retry of its own.
		p.config.retry = nil
	}

	if !live_prepare(p) {
		live_close(p)
		free(p)
		return nil
	}

	return &p.conn
}

server_bound :: proc(conn: ^quic.Server_Conn) {
	p := live_of(conn)
	p.admitted_us = transport_now_us()
	handshake_ecn_init(&p.handshake_ecn, p.config.ecn, p.ecn_capable)

	if s := p.server; s != nil && s.by_serial != nil {
		// Never more connections than slots, for which the map was sized.
		_, error := map_insert(&s.by_serial, p.serial, conn.index)
		assert(error == nil, "the serial map holds a slot for each connection")
	}

	server_ready_enter(p)
}

server_ingest :: proc(conn: ^quic.Server_Conn, datagram: []u8) {
	p := live_of(conn)
	server_ready_enter(p)
	if p.server != nil {
		live_hold(p, p.server.hold)
	}

	live_ingest(p, datagram)
}

server_refuse :: proc(
	user: rawptr,
	packet: []u8,
	from: net.Endpoint,
	metadata: net.UDP_Metadata,
	admission: quic.Retry_Admission,
) {
	listener_refuse(cast(^Server)user, packet, from)
}

server_close_refused :: proc(conn: ^quic.Server_Conn) {
	p := live_of(conn)
	// It goes at the Initial level: the client has no Handshake keys before
	// it sees a ServerHello, which is never sent.
	frames := [4]u8{ 0x1c, 0x02, 0, 0 }
	p.have_handshake = false
	_ = live_send_close(p, frames[:])
	die(p, "draining")
}

server_in_flight :: proc(conn: ^quic.Server_Conn) -> bool {
	p := live_of(conn)

	if p == nil {
		return false
	}

	return live_requests_in_flight(p)
}

server_reset_terminal :: proc(conn: ^quic.Server_Conn) {
	p := live_of(conn)

	if p != nil {
		// No datagram of its own reached it: the next pass frees it.
		server_ready_enter(p)
		live_reset_terminal(p)
	}
}

listener_listen :: proc(s: ^Server) -> (int, bool) {
	// What live_prepare would refuse for every connection is refused here,
	// once, instead of dropping each Initial in silence.
	if s == nil || !live_config_valid(s.config) || s.have_socket {
		return 0, false
	}

	s.endpoint = s.config.endpoint
	s.max_connections = s.config.max_connections
	s.max_per_address = s.config.max_connections_per_address
	s.retry = s.config.retry
	s.retry_above = s.config.retry_above
	s.reset = s.config.reset
	s.receive_wanted = listener_receive_buffer(s.config)
	server_install(s)
	port, listening := quic.listener_listen(&s.ln)

	if !listening {
		return port, false
	}

	// The ready set, due heap and serial map start empty and grow with the
	// table (server_grow).
	s.ready = make([dynamic]i32, s.allocator)
	s.serving = make([dynamic]i32, s.allocator)
	s.due = make([dynamic]Server_Due, s.allocator)
	s.by_serial = make(map[u64]int, s.allocator)
	s.scheduled = true

	return port, true
}

// The UDP receive buffer a listener with config asks for, in bytes; zero when
// it leaves the system's default.
listener_receive_buffer :: proc(config: Live_Config) -> int {
	return receive_buffer_wanted(config.receive_buffer_bytes)
}

listener_drain :: proc(s: ^Server) {
	if s == nil {
		return
	}

	s.draining = true

	for c in s.peers {
		quic.listener_table_visit()
		if p := live_of(c); p != nil {
			_ = live_begin_shutdown(p)
		}
	}

	server_ready_all(s)
}

listener_close :: proc(s: ^Server) {
	if s == nil {
		return
	}

	context.allocator = s.allocator

	for &c in s.peers {
		quic.listener_table_visit()
		p := live_of(c)

		if p == nil {
			continue
		}

		// Each live connection is told, so that its client does not
		// wait out its deadlines on a server that is gone.
		if !p.dead {
			live_close_notify(p, .H3_No_Error)
			_ = udp_flush(p.socket, &p.pending_output)
		}

		live_close(p)
		free(p)
		c = nil
	}

	delete(s.ready)
	delete(s.serving)
	delete(s.queued, s.allocator)
	delete(s.due)
	delete(s.by_serial)
	s.ready, s.serving, s.queued, s.due, s.by_serial = nil, nil, nil, nil, nil
	s.scheduled = false
	quic.listener_close(&s.ln)
}

// A request phase deadline (Live_Config.request_phases) bounds the peer, not
// the server: one that passed while octets the peer sent in time still wait in
// the socket, because the server's thread was not scheduled, is not enforced
// until they are taken in. It waits while consecutive receives keep finding
// datagrams, and for at most this many of them, so a socket that never empties
// cannot hold a deadline back for long.
PHASE_RECEIVE_BACKLOG :: 1024
// The longest listener_next_wait reports while any connection is held. It is
// the response rule's tick (http.RATE_TICK): every connection that holds
// anything is stepped, and its responses' accounts ticked, at least this
// often.
LISTENER_MAX_WAIT :: time.Second
#assert(LISTENER_MAX_WAIT == http.RATE_TICK)

// Each turn makes touched-peer and timer progress per receive, then services
// every sender before yielding. TLS setup attempts still end the turn early.
listener_step :: proc(s: ^Server) -> bool {
	if s == nil {
		return false
	}

	return quic.listener_step(&s.ln)
}

// listener_step that also reports whether the socket was drained: the turn
// ended because a receive found nothing. A turn that stopped after
// LISTENER_RECEIVE_STEPS datagrams or a TLS setup attempt may have left
// datagrams queued; step again before waiting on the socket.
listener_step_drained :: proc(s: ^Server) -> (alive, drained: bool) {
	if s == nil {
		return false, false
	}

	return quic.listener_step_drained(&s.ln)
}

// The listener's socket, borrowed: listener_close still closes it. ok is
// false before listener_listen succeeds and after listener_close.
listener_socket :: proc(s: ^Server) -> (socket: net.UDP_Socket, ok: bool) {
	if s == nil || !s.have_socket {
		return {}, false
	}

	return s.socket, true
}

// How long the listener may sleep before its next timer is due, for a caller
// that waits on listener_socket instead of stepping in a loop. armed is false
// when no timer is set: only a datagram needs a step. write: a connection
// holds a datagram the socket would not take; wait for the socket to become
// writable too. Every connection timer is counted (QUIC loss and idle timers,
// the handshake flight, handshake and closing deadlines, the pre-adoption idle
// clock, request phase and handler deadlines, request deadlines, CONNECT
// closing deadlines and the no-request limit); while any connection is held the wait is capped at
// LISTENER_MAX_WAIT. A dead connection is due now: the next step frees it.
listener_next_wait :: proc(s: ^Server) -> (wait: time.Duration, armed, write: bool) {
	at: i64
	at, armed, write = listener_next_due(s)

	if !armed {
		return 0, false, write
	}

	return time.Duration(max(at - transport_now_us(), 0)) * time.Microsecond, true, write
}

// When listener_next_wait's earliest timer is due, on transport_now_us's
// clock: a time already past when a timer is overdue.
listener_next_due :: proc(s: ^Server) -> (due: i64, armed, write: bool) {
	if s == nil || !s.have_socket {
		return 0, false, false
	}

	now := transport_now_us()
	earliest := i64(max(i64))
	held := false

	note :: proc(earliest: ^i64, at: i64) {
		if at < earliest^ {
			earliest^ = at
		}
	}

	// A connection out of the ready set is due at its entry in the due
	// heap and holds no datagram (live_service_skips).
	if at, out := server_due_earliest(s); out {
		held = true
		note(&earliest, at)
	}

	for i in s.ready {
		p := live_of(s.peers[i])

		if p == nil {
			continue
		}

		held = true
		listener_note_due(p, now, &earliest, &write)
	}

	// A Server stepped without listen has no set: every connection is in it.
	if !s.scheduled {
		for c in s.peers {
			quic.listener_table_visit()
			if p := live_of(c); p != nil {
				held = true
				listener_note_due(p, now, &earliest, &write)
			}
		}
	}

	if held {
		note(&earliest, now + i64(LISTENER_MAX_WAIT / time.Microsecond))
	}

	if earliest == max(i64) {
		return 0, false, write
	}

	return earliest, true, write
}

// listener_next_due for one connection of the ready set: lowers earliest to
// its earliest timer and sets write when it holds a datagram.
listener_note_due :: proc(p: ^Live, now: i64, earliest: ^i64, write: ^bool) {
	if p.pending_output.n > 0 && p.pending_output.retry_at == 0 {
		write^ = true
	}

	// A connection server_service passes by changed nothing since it last
	// serviced it whole, so the due time it recorded then still stands. A
	// listener holding many quiet connections pays one check for each
	// instead of a walk of its stream slots.
	if !p.transport.idle_expired && live_service_skips(p, now) {
		earliest^ = min(earliest^, p.next_due_us)
		return
	}

	earliest^ = min(earliest^, live_due(p, now))
}

// When the earliest of the connection's timers is due (transport_now_us;
// max(i64) when none is armed): every timer its passes enforce. A
// connection server_service passes by records it (Live.next_due_us), and
// the wait reads it (listener_note_due).
live_due :: proc(p: ^Live, now: i64) -> i64 {
	earliest := max(i64)

	note :: proc(earliest: ^i64, at: i64) {
		if at < earliest^ {
			earliest^ = at
		}
	}

	// Its transport ended at its idle timeout while its timers were read:
	// the next pass retires it.
	if p.transport.idle_expired {
		return now
	}

	// A connection in its closing state wakes the listener when that ends.
	if live_closing(p) {
		if at, timer_armed := transport_timer_us(&p.transport); timer_armed {
			return at
		}

		return max(i64)
	}

	if p.dead {
		return now
	}

	established := p.adopted || p.early_started

	// Before adoption the transport is not set up, so its timer is never
	// armed: the handshake's own timers below are all there is.
	when ODIN_TEST {
		assert(established || !p.transport.initialized, "a transport before adoption")
	}

	if p.timeout_closing && !p.adopted {
		note(&earliest, transport_us(p.timeout_until))
		if p.timeout_sent {
			note(&earliest, transport_us(p.timeout_last_sent + 1000))
		}
	}

	// A connection holding a datagram the socket did not take waits on
	// write readiness, or on a retry timer when the kernel was short of
	// buffers, and keeps its idle, loss and PTO timers, not the pacer's,
	// which waits for the socket (live_send_application).
	if established && p.pending_output.n == 0 {
		if at, timer_armed := transport_timer_us(&p.transport); timer_armed {
			note(&earliest, at)
		}

	} else if established {
		if at, due := pending_due_us(&p.transport, &p.pending_output); due {
			note(&earliest, at)
		}

	} else if !established && p.idle.initialized {
		if at, idle_armed := quic.idle_deadline(&p.idle, 1000); idle_armed {
			note(&earliest, transport_us(at))
		}
	}

	// Past it, the connection is closing (timeout_until above).
	if !p.complete && p.idle.initialized && !p.timeout_closing {
		note(&earliest, transport_us(p.handshake_deadline))
	}

	if !p.adopted && p.validated && p.flight_at != 0 {
		note(&earliest, transport_us(p.flight_at + p.flight_pto))
	}

	if limit := request_idle_ms(p.config); p.adopted && limit > 0 && p.request_quiet_at != 0 {
		quiet_until := p.request_quiet_at + (2 * limit if p.request_idle_closing else limit)
		note(&earliest, transport_us(quiet_until))
	}

	// The second GOAWAY of a graceful shutdown (live_goaway_tick).
	if p.shutdown.local_draining && !p.draining {
		note(&earliest, transport_us(p.shutdown.final_at))
	}

	// The close after it, when the peer has not acknowledged it
	// (live_close_due).
	if p.draining && !p.shutdown.close_started {
		note(&earliest, transport_us(p.shutdown.close_at))
	}

	if p.adopted &&
	   !p.duration_closing &&
	   p.config.max_connection_duration > 0 &&
	   p.admitted_us != 0 {
		note(&earliest, p.admitted_us + duration_us(p.config.max_connection_duration))
	}

	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(p, slot_at) or_continue

		if !slot.used || slot.released {
			continue
		}

		if p.config.request_phases.enabled {
			if slot.phase != .None && slot.phase != .Tunnel && slot.phase != .Terminal {
				note(&earliest, transport_us(slot.phase_until))
			}

		} else if live_deadline_bounds(slot) {
			note(&earliest, slot.deadline_us)
		}

		if slot.connect != nil && slot.connect.closing_us != 0 {
			note(&earliest, slot.connect.closing_us)
		}
	}

	return earliest
}

// True when a new connection may be allocated. Nil admit allows it and
// reserves nothing. A proc that returns true has reserved; the caller sets
// the Live's handshake_held so release runs once.
listener_may_admit :: proc(s: ^Server, reserved: ^bool) -> bool {
	admit := s.config.handshake_admit

	if admit == nil {
		return true
	}

	if !admit(s.config.handshake_user) {
		return false
	}

	reserved^ = true

	return true
}

// Sets whether the connection's timers wait for the datagrams its socket
// still gives (phase_hold): the request phase deadlines, the handshake
// deadline and the idle timer, the transport's own included
// (quic.Connection.idle_hold), which every transport entry point judges
// before it takes a datagram in. A request the peer sent before the idle
// deadline is then credited to the connection when it is read, not lost to
// a timer the server judged late. The hold lasts at most
// PHASE_RECEIVE_BACKLOG datagrams in a row and ends when a receive finds the
// socket empty, so a peer cannot keep a connection alive with it.
live_hold :: proc(state: ^Live, hold: bool) {
	state.phase_hold = hold
	state.transport.idle_hold = hold
}

// The allocation failed before a Live existed to carry the reservation.
listener_release_reservation :: proc(s: ^Server, reserved: bool) {
	if !reserved {
		return
	}

	if release := s.config.handshake_release; release != nil {
		release(s.config.handshake_user)
	}
}

// Sends what each connection of the ready set has. An established
// connection that took a datagram waits for the turn's last step (complete:
// the socket is empty, or the turn ends), so one ACK covers every packet the
// turn took in for it, where a send per datagram would acknowledge each
// alone. A connection still in its handshake is served on every step while
// it is in the set, and any whose timer is due. One with nothing to do
// until its due time leaves the set (live_service_skips), a handshake
// included, and comes back with a datagram, a mark or that time.
server_service :: proc(l: ^quic.Listener, complete: bool) {
	context.allocator = l.allocator
	s := cast(^Server)l
	now := transport_now_us()
	server_due_take(s, now)
	s.passes += 1

	// A Server stepped without listen has no set: every connection is in it.
	if !s.scheduled {
		for i in 0 ..< len(s.peers) {
			quic.listener_table_visit()
			s.visits += 1
			server_service_one(s, i, now, complete)
		}

		return
	}

	// The pass takes the queue. A connection that enters the set during it
	// (a handler that marks another) is taken in it when it is still
	// queued for it, else at the next pass; one that stays in the set (it
	// has no due entry) is queued for the next.
	s.ready, s.serving = s.serving, s.ready
	clear(&s.ready)

	for slot in s.serving {
		i := int(slot)
		s.queued[i] = false
		s.visits += 1
		server_service_one(s, i, now, complete)

		if p := live_of(s.peers[i]); p != nil && p.due_at == 0 {
			server_ready_enter(p)
		}
	}

	clear(&s.serving)

	when ODIN_TEST {
		server_ready_check(s, now)
	}
}

// server_service for the connection in slot i of the ready set.
server_service_one :: proc(s: ^Server, i: int, now: i64, complete: bool) {
	c := &s.peers[i]
	p := live_of(c^)

	if p == nil {
		return
	}

	live_hold(p, s.hold)

	if live_service_skips(p, now) && !p.transport.idle_expired {
		server_ready_leave(s, p)
		return
	}

	ready := complete || !p.adopted

	if !p.dead && !ready {
		at, armed := transport_timer_us(&p.transport)
		ready = armed && at <= now
	}

	serviced := !p.dead && ready

	// Once the pass is over, wherever it ends with the connection still
	// here: it may have changed its class (established, idle, busy,
	// closing; the timing tick below ends requests too) and its keys (ids
	// issued, reset tokens in use).
	defer if serviced && s.peers[i] == &p.conn {
		quic.listener_slot_update(&s.ln, i)
	}

	// A mark made while the connection is serviced (a handler that
	// answers another of its requests, a tunnel written from a step)
	// stays for the next pass: this one may have passed that request.
	if serviced {
		p.marked = false
		live_send(p)
		p.sent_bytes_in = p.bytes_in
	}

	if live_closing(p) {
		live_release_application(p)
		live_closing_send(p)
		return
	}

	// Within a burst (more datagrams wait) an established connection with
	// nothing due has its request timers and its quiet state looked at in
	// the complete pass at the burst's end: both walk its slots, which
	// would otherwise happen for every datagram of the burst.
	if ready && !live_timing_tick(p) ||
	   p.dead ||
	   p.adopted && quic.drain_complete(&p.transport, transport_now_us()) {
		server_ready_forget(s, p)
		quic.listener_slot_leave(&s.ln, i)
		live_close(p)
		free(p)
		return
	}

	if !ready {
		return
	}

	p.quiet = live_quiet(p)

	if p.quiet {
		p.next_due_us = live_next_due(p, transport_now_us())
	} else if serviced && !p.adopted && !p.early_started {
		p.next_due_us = live_handshake_due(p, transport_now_us())
	} else if serviced && p.config.marks_changes {
		at := transport_now_us()
		p.next_due_us = min(live_next_due(p, at), live_held_due(p, at))
		p.marked = p.marked || live_service_unfinished(p)
	}

	// live_next_due may have found the transport's idle period over
	// (quic.connection_timer ends it there): the connection stays for the
	// next pass, which retires it.
	if live_service_skips(p, transport_now_us()) && !p.transport.idle_expired {
		// A quiet connection gives back the slot pages and stream buffers it
		// kept: one serving requests back to back keeps them, an idle one
		// holds none.
		if p.quiet {
			live_slot_pages_settle(p)
			live_slot_buffers_settle(p)
		}

		server_ready_leave(s, p)
	}
}

// Under ODIN_TEST, after each pass: a connection out of the ready set has
// nothing to do before its due time, and that time waits in the due heap.
server_ready_check :: proc(s: ^Server, now: i64) {
	// A check of the tests, not a walk of the server: it counts no visit.
	for c, i in s.peers {
		p := live_of(c)

		if p == nil || server_ready_has(s, i) {
			continue
		}

		assert(live_service_skips(p, now), "a connection with due work is out of the ready set")
		assert(p.due_at != 0, "a connection out of the ready set has no due entry")
		// Its due time is no later than any of its timers, each read again:
		// a timer its recorded time left out would never wake it.
		due := live_due(p, now)
		assert(p.next_due_us <= due, "a timer comes before its due time")
		// It waits filed as what it is: an idle connection where eviction
		// looks for one, a busy one where it does not.
		filed := s.ln.slots[i].class
		assert(filed == quic.listener_class_of(&s.ln, i), "a connection waits misfiled")
	}
}

// Whether server_service may pass the connection by: it took no datagram
// since it last sent, no timer of it is due, and nothing that does not come
// with a datagram or a timer asks it to send (a datagram the socket held
// back, control or QPACK stream octets, a GOAWAY either way). It is still in
// its handshake, with no 0-RTT request (its next due time is then
// live_handshake_due's), or it is established and quiet, or it holds
// requests and the application marks every change it makes to them
// (Live_Config.marks_changes) and none is marked; such a connection waits
// for its handshake to complete. The requests it admitted
// (shutdown.have_admitted) do not count.
live_service_skips :: proc(p: ^Live, now: i64) -> bool {
	established := p.quiet || p.config.marks_changes && p.complete && !p.early_started
	handshake := !p.adopted && !p.early_started

	return(
		(p.adopted && established || handshake) &&
		!p.marked &&
		!p.dead &&
		p.bytes_in == p.sent_bytes_in &&
		now < p.next_due_us &&
		p.pending_output.n == 0 &&
		// Stream octets prepared before adoption go with it.
		(handshake || live_streams_sent(p)) &&
		!p.shutdown.local_draining &&
		!p.shutdown.pending &&
		!p.shutdown.sent &&
		!p.shutdown.received &&
		!p.shutdown.close_started &&
		!p.draining &&
		!p.timeout_closing &&
		!p.request_idle_closing &&
		!p.duration_closing \
	)
}

// Asks the next service pass to service the connection numbered connection
// (Server_Request.connection) whole: the application changed one of its
// requests in a way only that pass sees (Live_Config.marks_changes). A number
// no connection has, such as one already closed, marks nothing.
listener_mark :: proc(s: ^Server, connection: u64) {
	if s == nil || connection == 0 {
		return
	}

	if s.by_serial != nil {
		if i, found := s.by_serial[connection]; found {
			p := live_of(s.peers[i])
			assert(p != nil && p.serial == connection)
			p.marked = true
			server_ready_enter(p)
		}

		return
	}

	// A listener that does not listen keeps no map.
	for c in s.peers {
		quic.listener_table_visit()
		if p := live_of(c); p != nil && p.serial == connection {
			p.marked = true
			return
		}
	}
}

// listener_mark for every connection: the application cannot tell which of
// its requests changed, as after a wake from another thread.
listener_mark_all :: proc(s: ^Server) {
	if s == nil {
		return
	}

	for c in s.peers {
		quic.listener_table_visit()
		if p := live_of(c); p != nil {
			p.marked = true
			server_ready_enter(p)
		}
	}
}

// An established connection with nothing in flight: no request open, no
// request or response octets in the transport. Only a datagram or a timer
// makes it send.
live_quiet :: proc(p: ^Live) -> bool {
	return p.adopted && !p.early_started && !p.dead && !live_requests_in_flight(p)
}

// The control and QPACK stream octets of the connection are all sent.
live_streams_sent :: proc(p: ^Live) -> bool {
	return(
		p.control.sent >= p.control.n &&
		p.encoder.sent >= p.encoder.n &&
		p.decoder.sent >= p.decoder.n \
	)
}

// When a connection still in its handshake (not adopted, no 0-RTT request)
// has something to do without a datagram: each of its timers (live_due),
// its idle timer, the handshake deadline and, once its address is proven,
// the resend of its flight among them. An unproven one sends what its
// anti-amplification budget allows, which only bytes from the client
// renew.
live_handshake_due :: proc(p: ^Live, now: i64) -> i64 {
	return live_due(p, now)
}

// When the connection's earliest timer is due (transport_now_us; max(i64) when
// none): the transport's (loss, pacing, idle and drain), the handshake
// deadline, the no-request limit, the duration limit and the request phase
// deadlines.
live_next_due :: proc(p: ^Live, now: i64) -> i64 {
	due := max(i64)

	if at, timer_armed := transport_timer_us(&p.transport); timer_armed {
		due = min(due, at)
	}

	if !p.complete && p.idle.initialized {
		due = min(due, transport_us(p.handshake_deadline))
	}

	if limit := request_idle_ms(p.config); limit > 0 && p.request_quiet_at != 0 {
		quiet_until := p.request_quiet_at + (2 * limit if p.request_idle_closing else limit)
		due = min(due, transport_us(quiet_until))
	}

	if !p.duration_closing && p.config.max_connection_duration > 0 && p.admitted_us != 0 {
		due = min(due, p.admitted_us + duration_us(p.config.max_connection_duration))
	}

	if p.config.request_phases.enabled {
		for slot_at in 0 ..< LIVE_STREAMS {
			slot := live_slot_at(p, slot_at) or_continue

			if !slot.used { continue }
			if slot.released { continue }
			if slot.phase == .None { continue }
			if slot.phase == .Tunnel { continue }
			if slot.phase == .Terminal { continue }

			due = min(due, transport_us(slot.phase_until))
		}
	}

	return due
}

// Whether the request deadline of slot, without request phases, ends
// something when it passes (live_prepare_response): a request the peer has
// not finished, or one its handler has not answered.
live_deadline_bounds :: proc(slot: ^In_Stream) -> bool {
	if slot.cancel_pending || slot.id & 3 != 0 || !slot.opened {
		return false
	}

	unfinished := !slot.dispatched && !slot.discard
	unanswered := slot.dispatched && !slot.ready && slot.refused == 0 && !slot.extended

	return unfinished || unanswered
}

// When a connection that holds requests is due besides live_next_due's
// timers: its response accounts' tick (LISTENER_MAX_WAIT, which is
// http.RATE_TICK), the request deadline of a request without phases that the
// peer has not finished or its handler has not answered
// (live_prepare_response), and the closing deadline of a tunnel whose handler
// is done (extended_server_step), all on the monotonic clock. The tick falls
// on the next whole LISTENER_MAX_WAIT of transport_now_us, so every held
// connection is due at the same wake of the listener, not each at its own.
live_held_due :: proc(p: ^Live, now: i64) -> i64 {
	tick := i64(LISTENER_MAX_WAIT / time.Microsecond)
	due := (now / tick + 1) * tick

	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(p, slot_at) or_continue

		if !slot.used { continue }
		if slot.released { continue }
		if slot.cancel_pending { continue }

		if !p.config.request_phases.enabled && live_deadline_bounds(slot) {
			due = min(due, slot.deadline_us)
		}

		if endpoint := slot.connect;
		   endpoint != nil && endpoint.app_done && endpoint.closing_us != 0 {
			due = min(due, endpoint.closing_us)
		}
	}

	return due
}

// Work a service of the connection left that only another pass takes up,
// with no datagram, timer or mark to bring it: a QPACK cancellation waiting
// for room on the decoder stream, a request waiting for the encoder stream,
// a unidirectional stream with octets not yet parsed.
live_service_unfinished :: proc(p: ^Live) -> bool {
	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(p, slot_at) or_continue

		if !slot.used { continue }
		if slot.cancel_pending { return true }
		if slot.released { continue }
		if slot.qpack_waiting { return true }
		if slot.opened && slot.id & 2 != 0 && slot.parsed < slot.contig { return true }
	}

	return false
}

// Admission/producer ownership and retained transport ownership are separate.
// Drain callers must keep pumping while either remains until their deadline.
listener_pending :: proc(s: ^Server) -> bool {
	if s == nil {
		return false
	}

	for c in s.peers {
		quic.listener_table_visit()
		p := live_of(c)

		if p == nil || p.dead {
			continue
		}

		if p.shutdown.pending {
			return true
		}

		if p.pending_output.n > 0 || p.shutdown.local_draining && !p.shutdown.close_started {
			return true
		}

		// A connection that closed, or failed and sent its CONNECTION_CLOSE
		// (fail_close_pending), sends and delivers nothing more, and none of
		// its stream data is acknowledged.
		closed :=
			p.transport.phase == .Draining ||
			p.transport.phase == .Closed ||
			p.transport.phase == .Failed && !p.transport.fail_close_pending

		if p.shutdown.close_started && !closed {
			return true
		}

		if p.control.sent < p.control.n { return true }
		if p.encoder.sent < p.encoder.n { return true }
		if p.decoder.sent < p.decoder.n { return true }

		for slot_at in 0 ..< LIVE_STREAMS {
			slot := live_slot_at(p, slot_at) or_continue

			if slot.cancel_pending {
				return true
			}

			if !slot.released &&
			   (
				slot.opened && slot.msg.class == .Request ||
					p.config.request_phases.enabled && slot.phase != .None
			) {
				return true
			}
		}

		// What a closed connection's buffers still hold, such as the second
		// GOAWAY whose acknowledgment the close does not wait for
		// (server_shutdown_progress), would hold the listener until the
		// closing period of three PTOs ended.
		if p.adopted && !closed {
			for &b in p.transport.bufs {
				if b.used && (b.n > 0 || b.fin && !b.fin_acked || b.reset && !b.reset_sent) {
					return true
				}
			}
		}
	}

	return false
}

// Endpoint drives the HTTP/3 codec over a quic.Connection.
// Core owns retained STREAM bytes, flow control, ACKs and loss recovery. This
// low-level helper admits messages up to STREAM_BYTES; Live and Client stream
// larger messages through bounded incremental application buffers. Material
// initialization is for deterministic fixtures; live TLS drivers transfer their
// authenticated handshake with quic.adopt_established.

STREAM_CAP :: quic.CONNECTION_STREAM_BYTES
ENDPOINT_STREAMS :: quic.CONNECTION_STREAMS

Inbound :: struct {
	type:        u64,
	headers:     int,
	data:        int,
	settings:    int,
	consumed:    int,
	acknowledge: bool,
	fin:         bool,
	error:       Error,
	// Whom error ends (Error_Scope).
	scope:       Error_Scope,
}

Drive_Stream :: struct {
	used:    bool,
	id:      u64,
	opened:  bool,
	sending: bool,
	discard: bool,
	recv:    Stream,
	send:    Stream,
	raw:     [STREAM_CAP]u8,
	n:       int,
	parsed:  int,
	fin:     bool,
}

Endpoint :: struct {
	quic:    ^quic.Connection,
	role:    Role,
	limits:  Limits,
	ends:    Endpoint_Streams,
	peer:    Peer_Settings,
	enc:     Encoder,
	dec:     Decoder,
	streams: [ENDPOINT_STREAMS]Drive_Stream,
}

endpoint_init :: proc(
	ep: ^Endpoint,
	connection: ^quic.Connection,
	role: Role,
	enc_entries: []Entry,
	enc_storage: []u8,
	refs: []Section_Ref,
	dec_entries: []Entry,
	dec_storage: []u8,
	blocked: []Blocked_Stream,
	max_capacity: u32,
	peer_blocked: int,
	limits: Limits,
) -> Error {
	if ep == nil || connection == nil || !connection.initialized {
		return .Invalid_Config
	}

	if role != .Client && role != .Server {
		return .Invalid_Config
	}

	want := quic.Role.Client if role == .Client else quic.Role.Server

	if connection.role != want {
		return .Invalid_Config
	}

	if error := limits_validate(limits); error != nil {
		return error
	}

	enc: Encoder
	dec: Decoder
	if error := encoder_init(
		&enc,
		enc_entries,
		enc_storage,
		refs,
		max_capacity,
		peer_blocked,
		limits,
	);
	   error != nil {
		return error
	}

	if error := decoder_init(&dec, dec_entries, dec_storage, blocked, max_capacity, nil, limits);
	   error != nil {
		return error
	}

	ep^ = {}
	ep.quic = connection
	ep.role = role
	ep.limits = limits
	ep.enc = enc
	ep.dec = dec
	return {}
}

// nth locally initiated bidirectional stream. Client ids are 0, 4, 8, ...
// Server ids are 1, 5, 9, ... Peer-initiated bidirectional ids may be replied to.
local_bidi :: proc(role: Role, nth: u64) -> (u64, bool) {
	if role != .Client && role != .Server {
		return 0, false
	}

	if nth > MAX_VARINT / 4 {
		return 0, false
	}

	base: u64 = 0 if role == .Client else 1

	return base + nth * 4, true
}

// nth locally initiated unidirectional stream. Client ids are 2, 6, 10, ...
// Server ids are 3, 7, 11, ...
local_uni :: proc(role: Role, nth: u64) -> (u64, bool) {
	if role != .Client && role != .Server {
		return 0, false
	}

	if nth > MAX_VARINT / 4 {
		return 0, false
	}

	base: u64 = 2 if role == .Client else 3

	return base + nth * 4, true
}

stream_state :: proc(ep: ^Endpoint, id: u64) -> (n, parsed: int, fin, ok: bool) {
	slot := drive_slot(ep, id, false)

	if slot == nil {
		return 0, 0, false, false
	}

	return slot.n, slot.parsed, slot.fin, true
}

stream_bytes :: proc(ep: ^Endpoint, id: u64) -> []u8 {
	slot := drive_slot(ep, id, false)

	if slot == nil {
		return nil
	}

	return slot.raw[:slot.n]
}

// Control-stream preface: stream type, then one SETTINGS frame. The bytes
// still have to be admitted with write_stream.
encode_control :: proc(dst: []u8, settings: []Setting) -> (int, Error, Error_Scope) {
	payload: [256]u8
	pn, perr, perr_scope := settings_encode(payload[:], settings)

	if perr != nil {
		return 0, perr, perr_scope
	}

	tn, terr := varint_encode(dst, STREAM_CONTROL)

	if terr != nil {
		return 0, terr, .None
	}

	fn, ferr := frame_encode(dst[tn:], FRAME_SETTINGS, payload[:pn])

	if ferr != nil {
		return 0, ferr, .None
	}

	return tn + fn, {}, .None
}

// Headers plus an optional DATA frame. Admits both with stream_frame.
// Does not call quic.write; a message larger than the QUIC stream buffer
// is reported by write_stream.
encode_message :: proc(
	ep: ^Endpoint,
	id: u64,
	dst: []u8,
	fields: []Field,
	body: []u8,
	kind: Section_Kind,
) -> (
	int,
	Error,
	Error_Scope,
) {
	if ep == nil || (ep.role != .Client && ep.role != .Server) {
		return 0, .Invalid_Config, .None
	}

	if id % 4 > 1 {
		return 0, .Invalid_Input, .None
	}

	slot := drive_slot(ep, id, true)

	if slot == nil {
		return 0, .Limit_Exceeded, .None
	}

	if !slot.sending {
		slot.send.class = .Request
		slot.sending = true
	}

	block: [STREAM_CAP]u8
	bn, berr, berr_scope := headers_encode(&ep.enc, id, block[:], fields, kind)

	if berr != nil {
		return 0, berr, berr_scope
	}

	hn, herr := frame_encode(dst, FRAME_HEADERS, block[:bn])

	if herr != nil {
		return 0, herr, .None
	}

	total := hn

	if len(body) > 0 {
		dn, derr := frame_encode(dst[total:], FRAME_DATA, body)

		if derr != nil {
			return 0, derr, .None
		}

		total += dn
	}

	trial := slot.send

	if error, scope := stream_frame(&trial, ep.role, FRAME_HEADERS); error != nil {
		return 0, error, scope
	}

	if len(body) > 0 {
		if error, scope := stream_frame(&trial, ep.role, FRAME_DATA); error != nil {
			return 0, error, scope
		}
	}

	slot.send = trial
	return total, {}, .None
}

write_stream :: proc(
	ep: ^Endpoint,
	id: u64,
	data: []u8,
	fin: bool,
) -> (int, quic.Connection_Error) {
	if ep == nil || ep.quic == nil {
		return 0, .Invalid
	}

	return quic.write(ep.quic, id, data, fin)
}

write_message :: proc(
	ep: ^Endpoint,
	id: u64,
	dst: []u8,
	fields: []Field,
	body: []u8,
	kind: Section_Kind,
	fin: bool,
) -> (
	int,
	Error,
	quic.Connection_Error,
) {
	n, err, _ := encode_message(ep, id, dst, fields, body, kind)

	if err != nil {
		return 0, err, .None
	}

	wn, qerr := write_stream(ep, id, dst[:n], fin)

	return wn, {}, qerr
}

// Frame bytes only. Does not admit the frame. The receiver still runs
// stream_frame, so a DATA frame before HEADERS stays a connection error.
write_frame :: proc(
	ep: ^Endpoint,
	id: u64,
	type: u64,
	payload: []u8,
	fin: bool,
) -> (int, Error, quic.Connection_Error) {
	if ep == nil {
		return 0, .Invalid_Config, .None
	}

	buf: [STREAM_CAP]u8
	n, err := frame_encode(buf[:], type, payload)

	if err != nil {
		return 0, err, .None
	}

	wn, qerr := write_stream(ep, id, buf[:n], fin)

	return wn, {}, qerr
}

// Pulls whatever quic.read has, then decodes one frame or one QPACK
// instruction. Frame and QPACK failures leave the buffer where it was and
// report consumed 0. H3_MESSAGE_ERROR still reports the frame's consumed
// count. Blocked does not wait.
accept_frame :: proc(
	ep: ^Endpoint,
	id: u64,
	fields: []Field,
	storage: []u8,
	data_dst: []u8,
	settings_dst: []Setting,
	scratch: []u8,
	kind: Section_Kind,
) -> (
	Inbound,
	quic.Connection_Error,
) {
	if ep == nil || ep.quic == nil {
		return { error = .Invalid_Config }, .Invalid
	}

	if qerr := read_stream(ep, id); qerr != .None {
		return {}, qerr
	}

	return decode_one(ep, id, fields, storage, data_dst, settings_dst, scratch, kind), .None
}

drive_slot :: proc(ep: ^Endpoint, id: u64, create: bool) -> ^Drive_Stream {
	if ep == nil {
		return nil
	}

	for &slot in ep.streams {
		if slot.used && slot.id == id {
			return &slot
		}
	}

	if !create {
		return nil
	}

	for &slot in ep.streams {
		if !slot.used {
			slot = {}
			slot.used = true
			slot.id = id
			return &slot
		}
	}

	return nil
}

read_stream :: proc(ep: ^Endpoint, id: u64) -> quic.Connection_Error {
	slot := drive_slot(ep, id, true)

	if slot == nil {
		return .Capacity
	}

	free := STREAM_CAP - slot.n

	if free == 0 && slot.parsed > 0 {
		remain := slot.n - slot.parsed
		copy(slot.raw[:remain], slot.raw[slot.parsed:slot.n])
		slot.n = remain
		slot.parsed = 0
		free = STREAM_CAP - slot.n
	}

	dst := slot.raw[slot.n:][:free]
	n, fin, err := quic.read(ep.quic, id, dst)

	if err != .None {
		if slot.n == 0 && !slot.opened {
			slot.used = false
		}

		return err
	}

	if n == 0 && !fin && slot.n == 0 && !slot.opened {
		slot.used = false
		return .None
	}

	slot.n += n

	if fin {
		slot.fin = true
	}

	return .None
}

peer_role :: proc(role: Role) -> Role {
	if role == .Client {
		return .Server
	}

	return .Client
}

decode_one :: proc(
	ep: ^Endpoint,
	id: u64,
	fields: []Field,
	storage: []u8,
	data_dst: []u8,
	settings_dst: []Setting,
	scratch: []u8,
	kind: Section_Kind,
) -> Inbound {
	slot := drive_slot(ep, id, false)

	if slot == nil {
		return { error = .Need_Input }
	}

	if slot.parsed == slot.n {
		out: Inbound
		out.fin = slot.fin

		if !slot.fin {
			out.error = .Need_Input
		}

		return out
	}

	if !slot.opened {
		if id % 4 <= 1 {
			slot.recv.class = .Request
			slot.opened = true
		} else {
			class, _, consumed, error := uni_preamble(slot.raw[slot.parsed:slot.n])

			if error != nil {
				return { error = error }
			}

			if accept, accept_scope := uni_accept(&ep.ends, class); accept != nil {
				return { error = accept, scope = accept_scope }
			}

			// Only a server pushes: a push stream from a client is
			// H3_STREAM_CREATION_ERROR (RFC 9114 section 6.2.2).
			if class == .Push && ep.role == .Server {
				refused, refused_scope := connection_error(.H3_Stream_Creation_Error)

				return { error = refused, scope = refused_scope }
			}

			slot.recv.class = class
			slot.parsed += consumed
			slot.opened = true

			if class == .Grease {
				slot.discard = true
			}
		}
	}

	if slot.discard {
		taken := slot.n - slot.parsed
		slot.parsed = slot.n
		return { consumed = taken, fin = slot.fin }
	}

	if slot.parsed == slot.n {
		return {fin = slot.fin, error = {} if slot.fin else .Need_Input}
	}

	rest := slot.raw[slot.parsed:slot.n]

	switch slot.recv.class {
	case .Encoder:
		n, error, scope := encoder_stream_decode(&ep.dec.table, rest, scratch, ep.limits, slot.fin)

		if error != nil {
			return { error = error, scope = scope }
		}

		slot.parsed += n
		return { consumed = n, fin = slot.fin && slot.parsed == slot.n }
	case .Decoder:
		n, error, scope := decoder_instruction(&ep.enc, rest, slot.fin)

		if error != nil {
			return { error = error, scope = scope }
		}

		slot.parsed += n
		return { consumed = n, fin = slot.fin && slot.parsed == slot.n }
	case .Grease:
		taken := slot.n - slot.parsed
		slot.parsed = slot.n
		return { consumed = taken, fin = slot.fin }
	case .Control, .Request, .Push:
		return decode_frame(ep, slot, fields, storage, data_dst, settings_dst, kind)
	}

	return { error = .Invalid_Input }
}

decode_frame :: proc(
	ep: ^Endpoint,
	slot: ^Drive_Stream,
	fields: []Field,
	storage: []u8,
	data_dst: []u8,
	settings_dst: []Setting,
	kind: Section_Kind,
) -> Inbound {
	rest := slot.raw[slot.parsed:slot.n]
	frame, consumed, error, scope := frame_decode(rest, ep.limits.max_frame_payload)
	// Each frame is decoded whole from a buffer of STREAM_CAP octets: one
	// that cannot fit it would wait for input forever, so it fails at once.
	if error == .Need_Input {
		if _, length, header, header_error := normal_frame_header(rest); header_error == nil {
			if length > u64(STREAM_CAP - header) {
				return { error = .Limit_Exceeded, scope = .Connection }
			}
		}
	}

	if error != nil {
		return { error = error, scope = scope }
	}

	trial := slot.recv

	if error, scope = stream_frame(&trial, peer_role(ep.role), frame.type); error != nil {
		return { error = error, scope = scope }
	}

	out := Inbound {
		type = frame.type,
	}

	switch frame.type {
	case FRAME_HEADERS:
		count, _, _, acknowledge, decoded, decoded_scope := headers_decode(
			&ep.dec,
			slot.id,
			frame.payload,
			fields,
			storage,
			kind,
			true,
		)

		if decoded != nil && decoded != Error_Code.H3_Message_Error {
			return { error = decoded, scope = decoded_scope }
		}

		out.headers = count
		out.acknowledge = acknowledge
		out.error = decoded
	case FRAME_DATA:
		if len(data_dst) < len(frame.payload) {
			return { error = .Destination_Undersized }
		}

		if len(frame.payload) > 0 {
			copy(data_dst[:len(frame.payload)], frame.payload)
		}

		out.data = len(frame.payload)
	case FRAME_SETTINGS:
		count, decoded, decoded_scope := settings_decode(frame.payload, settings_dst)

		if decoded != nil {
			return { error = decoded, scope = decoded_scope }
		}

		applied, aerr, aerr_scope := settings_apply(settings_dst[:count])

		if aerr != nil {
			return { error = aerr, scope = aerr_scope }
		}

		ep.peer = applied
		out.settings = count
	}

	slot.recv = trial
	slot.parsed += consumed
	out.consumed = consumed
	out.fin = slot.fin && slot.parsed == slot.n
	return out
}
