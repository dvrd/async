package async

// The HTTP/3 client facade: exchanges and RFC 9220 tunnels over the http/v3
// capsule's pool, each driven by one task that waits on its lane's socket and
// next timer instead of blocking a worker. The capsule does the protocol and
// keeps the lanes (QUIC connections); this file resolves names only when no
// lane can take a request, pushes request bodies, buffers response bodies
// (decoding them when asked), and arms exactly the waits a lane needs.
//
// The exchange, its field lowercasing, pool reuse (with a dummy 0.0.0.0 address
// on a reuse) and the websocket CONNECT follow surf's HTTP/3 client.
//
// Lifetime, for one exchange (a tunnel is the same with h3_tunnel_open):
//
// - The task calls h3_exchange_begin, then on every resume makes its h3_
//   calls (h3_exchange_write, h3_exchange_head, h3_exchange_read, ...) first
//   and returns h3_exchange_resume. h3_exchange_destroy, on the task, frees it.
// - Never copy or move an H3_Exchange or H3_Client_Tunnel after it began.
// - An exchange or tunnel holds its lane while it runs: no other exchange or
//   tunnel uses that QUIC connection meanwhile, and a pool of max_lanes lanes
//   runs at most that many at once (more get .Capacity). An exchange gives its
//   lane back once its response is complete; a tunnel when it closes.
// - Each holder watches a close-on-exec duplicate of its lane's socket,
//   adopted by its own task; the pool keeps and closes the socket itself.

import "core:crypto/x509"
import "core:mem"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:time"
import http "http"
import http3 "http/v3"
import rt "runtime"

// The lanes an H3_Pool keeps when H3_Pool_Config.max_lanes is zero.
H3_DEFAULT_LANES :: http3.DEFAULT_POOL_LANES
// Interim (1xx) responses an HTTP/3 exchange skips before the final one when
// H3_Pool_Config.max_informational is zero: the capsule's bound, 16.
H3_DEFAULT_INFORMATIONAL :: http3.MAX_INFORMATIONAL

// Settings for an H3_Pool. Zero values select the defaults named.
H3_Pool_Config :: struct {
	// QUIC connections kept at once, 1 to 32. Zero is H3_DEFAULT_LANES.
	max_lanes:               int,
	// Zero is the capsule's 30 s.
	idle:                    H3_Idle_Config,
	// Zero is the capsule's QPACK defaults.
	qpack:                   H3_Qpack_Config,
	// Send ECN marks when the path supports them. Zero is off.
	ecn:                     bool,
	// The UDP receive buffer each lane's socket asks for, in bytes: a burst
	// of response datagrams waits there while the lane's task is busy, and
	// what does not fit is dropped (Linux's default is about 208 KiB). Zero
	// is H3_DEFAULT_RECEIVE_BUFFER_BYTES; H3_RECEIVE_BUFFER_OFF leaves the
	// system's default; any other negative value, or one over
	// H3_MAX_RECEIVE_BUFFER_BYTES, is .Invalid_Config. Best effort: the
	// system caps it (net.core.rmem_max on Linux) and a refusal is no error.
	receive_buffer_bytes:    int,
	// The largest response body accepted, in octets as sent, at most
	// HTTP_MAX_BODY_SIZE; a larger one fails the exchange with .Capacity.
	// Zero is HTTP_DEFAULT_MAX_BODY_SIZE.
	max_response_body_bytes: i64,
	// The body once decoded, at most HTTP_MAX_BODY_SIZE; over it
	// h3_exchange_read fails with .Capacity (decode = .Decoded_Limit). Zero
	// is max_response_body_bytes.
	max_decoded_bytes:       i64,
	// The octets of names and values a response head, or its trailers, may
	// hold, advertised to the server in SETTINGS_MAX_FIELD_SECTION_SIZE; a
	// larger one fails the exchange. Zero is H3_MAX_RESPONSE_HEAD_BYTES
	// (64 KiB), the most; a negative value or one above it is
	// .Invalid_Config.
	max_head_bytes:          int,
	// 1xx responses skipped before the final one, as the HTTP/1.1 and HTTP/2
	// clients' max_informational: one more fails the exchange with .Capacity
	// (Too_Many_Informational). Zero is H3_DEFAULT_INFORMATIONAL; a negative
	// value is .Invalid_Config.
	max_informational:       int,
	// Codings to decode: accept-encoding is advertised when a request has
	// none, and h3_exchange_read decodes a body sent with one of them in its
	// one content-encoding field. A request with its own accept-encoding
	// decodes nothing. Zero decodes none.
	decode:                  bit_set[Coding],
	// Bounds the silence of a response body once its head arrived: a body
	// read (h3_exchange_read) that finds nothing starts the timer, and every
	// body octet the exchange takes in stops it, so only time the exchange
	// waits on the server counts (an exchange whose caller does not read
	// stops taking the body in, and QUIC's flow control holds the server
	// back). On expiry the exchange fails with .Deadline_Exceeded and its
	// stream is reset. A Client sets its own for its exchanges
	// (Client_Config.body_idle_timeout). Zero is
	// CLIENT_DEFAULT_BODY_IDLE_TIMEOUT; CLIENT_BODY_IDLE_OFF turns it off;
	// any other negative value is .Invalid_Config.
	body_idle_timeout:       time.Duration,
	// Holds the lanes and every exchange's and tunnel's buffers. It is used
	// from every task that runs on the pool, so it must be usable from every
	// worker. Zero is context.allocator at h3_pool_init.
	allocator:               mem.Allocator,
}

// A pool of HTTP/3 lanes shared by the tasks that run exchanges and tunnels
// on it. Never copy or move it after h3_pool_init. A lane no exchange or
// tunnel holds is served by the pool's keeper, a task of its own on the
// runtime of the exchange or tunnel that gave the lane back: it acknowledges
// what the server sent, probes for losses and closes the lane at its idle
// timeout. It runs from the first lane given back until h3_pool_destroy or
// its runtime stops, parked with nothing armed while no lane is idle, and
// takes one task of that runtime's task_capacity meanwhile, and one of its
// io_capacity per idle lane, whose socket it waits on so that what the lane
// receives is read when it arrives. A runtime that has no task to spare
// leaves its idle lanes to their next exchange; one with no io slot to spare
// leaves a lane's input to its next timer. A lane
// whose handshake did not complete is closed when its exchange or tunnel
// ends: it borrowed their roots, certificates and session cache.
H3_Pool :: struct {
	_pool:              http3.Pool,
	_mutex:             sync.Mutex,
	_system_roots:      Cert_Pool,
	_have_system_roots: bool,
	// Loads the system roots into _system_roots: cert_pool_load_system when
	// nil. A test sets one that fails, which no readable trust store can.
	_load_system_roots: proc(pool: ^Cert_Pool) -> (bool, TLS_Error),
	_config:            H3_Pool_Config,
	_allocator:         mem.Allocator,
	_self:              ^H3_Pool,
	// Exchanges and tunnels begun on the pool and not freed yet; atomic, as
	// they run on other tasks' workers.
	_users:             int,
	// The keeper: a task that serves the lanes no exchange or tunnel holds
	// (http3.pool_maintain) at their earliest timer, started on the runtime
	// of the exchange or tunnel that gave a lane back (h3_keeper_arm). Two
	// records, so a new keeper can start while the last one ends (its
	// runtime stopping): _keeper is the current one, nil before the first.
	// Under _mutex, but _keepers.
	_keeper:            ^H3_Keeper,
	_keeper_records:    [2]H3_Keeper,
	// A take could not close a keeper's watch (its task was running):
	// h3_pool_unlock closes it once the lock is released.
	_drops_pending:     bool,
	// Keeper tasks registered whose on_done has not returned; atomic. A
	// keeper's last touch of the pool is its decrement, so h3_pool_destroy
	// frees the pool only at zero.
	_keepers:           int,
}

// One keeper task of an H3_Pool and what it owns. Under the pool's _mutex.
H3_Keeper :: struct {
	_task:    Task,
	_pool:    ^H3_Pool,
	_runtime: ^Runtime,
	// Registered: from its spawn until its on_done.
	_busy:    bool,
	// Registered and not cancelled: it looks at the pool again by _at.
	_live:    bool,
	_at:      time.Tick,
	// It parks: no lane is idle and open, so nothing is armed.
	_parked:  bool,
	// Its resumes that took the pool's lock, and those that found it held
	// and slept instead (atomic), for the tests that bound how often it runs.
	_passes:     int,
	_contended:  int,
	// The keeper's own: how long it sleeps after finding the lock held.
	_backoff:    time.Duration,
	// The idle lanes' sockets it waits on, by pool slot, so it reads what
	// they receive when it arrives: an acknowledgment read at the next timer
	// instead would give an RTT sample late by that much.
	_watches: [http3.POOL_CAP]H3_Keeper_Watch,
}

// A close-on-exec duplicate of an idle lane's socket, adopted by its keeper.
H3_Keeper_Watch :: struct {
	// A take could not close it while its keeper ran: the keeper closes it
	// on its next resume, or h3_pool_unlock once the lock is released.
	_drop:    bool,
	// The lane's number in its pool (Pool_Slot.lane): neither the client's
	// address nor its socket's descriptor tells one lane from the next.
	_lane:    u64,
	_socket:  Datagram_Socket,
	_watched: bool,
}

// A response head. headers (lowercase, without pseudo-headers) live until
// h3_exchange_destroy.
H3_Response :: struct {
	status:         int,
	headers:        []http.Header,
	// From content-length, or -1 without one or when the body is decoded.
	content_length: i64,
	// The coding h3_exchange_read decodes (H3_Pool_Config.decode), or
	// .Identity when the body arrives as sent.
	coding:         Coding,
}

// Why an HTTP/3 exchange or tunnel failed (docs/errors.md, section 2), as the
// handles keep it: h3_failure_cause reads the cause out of it, and the peer's
// code and not_processed have accessors of their own.
H3_Failure_Detail :: struct {
	// The terminal Error, the one the handle's calls return.
	error:         Error,
	// A request the facade refused, or a body it could not decode
	// (.Content_Decoding_Failed).
	http:          http.Error,
	// What the capsule reported.
	client:        http3.Client_Error,
	decode:        Coding_Decode_Error,
	// The trust store's failure when the system roots could not be loaded
	// for the dial (error is .Invalid_Config then): the store's own error,
	// or TLS_General_Error.Invalid_Trust_Roots for a store without a
	// certificate.
	tls:           TLS_Error,
	// The HTTP/3 error code of the peer's stream reset, when it reset the
	// exchange's or tunnel's stream (.Peer_Reset); zero otherwise.
	peer_code:     u64,
	// The server did not process the request (it was refused before
	// processing, or never reached it): safe to retry elsewhere.
	not_processed: bool,
	// The request went out on a lane that had served before, and the lane
	// was lost (its idle timer, or a stateless reset) before any response
	// octet and before the server acknowledged any of the request: the
	// server let the connection go first, most likely, and did not read it.
	// Not proof, as not_processed is (an acknowledgement can be lost), so
	// a request that left the client is sent again for it only for an
	// idempotent method; one that never left is sent again whatever its
	// method (client_h3_retry).
	lane_lost:     bool,
}

// The lane deadline of an exchange whose head lifted its bound: later than
// any clock reading.
H3_NO_DEADLINE :: time.Time{ _nsec = max(i64) }

// The most specific cause of an HTTP/3 failure: the body decoder's error, the
// HTTP-level reason (a request the facade refused), what the capsule's
// Client_Error says beyond the Error (a certificate the roots do not trust is
// TLS_Protocol_Error.Bad_Certificate, a response body over its limit
// HTTP_Error.Body_Oversized), else the Error the handle's calls return. nil
// while it has not failed.
h3_failure_cause :: proc(f: H3_Failure_Detail) -> Error {
	if f.error == nil {
		return nil
	}

	if f.decode != .None {
		return f.decode
	}

	if f.http != nil && f.http != .IO_Failed && f.http != .Deadline_Failed {
		return http_cause(f.http)
	}

	if f.tls != nil {
		return tls_cause(f.tls)
	}

	#partial switch f.client {
	case .Certificate:
		return TLS_Protocol_Error.Bad_Certificate
	case .Body_Limit:
		return HTTP_Error.Body_Oversized
	}

	return f.error
}

// One request and its response on an H3_Pool. Caller memory: zero it before
// h3_exchange_begin and never move it until h3_exchange_destroy.
H3_Exchange :: struct {
	_self:            ^H3_Exchange,
	_pool:            ^H3_Pool,
	_task:            ^Task,
	_runtime:         ^Runtime,
	_allocator:       mem.Allocator,
	_state:           H3_Client_State,
	_target:          H3_Target,
	_resolve:         Resolve,
	_resolving:       bool,
	_px:              http3.Pool_Exchange,
	_begun:           bool,
	_watch:           Datagram_Socket,
	_watched:         bool,
	_request:         http3.Client_Request,
	_upload:          http3.Upload_Source,
	_sink:            http3.Body_Sink,
	_method:          http.Method,
	_content_length:  i64,
	_written:         i64,
	_finished:        bool,
	_out:             []u8,
	_out_n:           int,
	_request_trailers: []http3.Field,
	// The bytes of _request_trailers' names and values.
	_trailer_names:   []u8,
	_in:              []u8,
	_in_at, _in_n:    int,
	_in_end:          bool,
	_head:            bool,
	// A head, 1xx included, arrived.
	_started:         bool,
	_response:        H3_Response,
	_header_storage:  []u8,
	_trailers:        []http.Header,
	_trailer_storage: []u8,
	_decoder:         Body_Decoder,
	_decoding:        bool,
	// The request carried its own accept-encoding: nothing is decoded.
	_decode_off:      bool,
	_decode_done:     bool,
	// A coded body octet reached the decoder: a coded body that ends before
	// its first octet is an empty body, not a truncated one.
	_coded_seen:      bool,
	_on_wire:         bool,
	// The body idle bound (H3_Pool_Config.body_idle_timeout, or the
	// Client's), and its timer (Idle_Clock): armed by a body read that found
	// nothing, stopped once body octets came in.
	_idle_timeout:    time.Duration,
	_idle:            Idle_Clock,
	// The deadline is the Client's default bound for a request without
	// one (CLIENT_H3_TIMEOUT): it ends once the head arrived, as over
	// HTTP/1.1 and HTTP/2, and the body idle bound guards the body.
	_head_bound:      bool,
	_error:           Error,
	_failure:         H3_Failure_Detail,
}

// An RFC 9220 tunnel opened by a client: the DATA frames of one extended
// CONNECT stream as a byte stream. Caller memory: zero it before
// h3_tunnel_open and never move it. It frees what it holds once it closes
// (h3_tunnel_resume returns .Done); h3_tunnel_reset closes it at once.
H3_Client_Tunnel :: struct {
	_self:           ^H3_Client_Tunnel,
	_pool:           ^H3_Pool,
	_task:           ^Task,
	_runtime:        ^Runtime,
	_allocator:      mem.Allocator,
	_state:          H3_Client_State,
	_target:         H3_Target,
	_resolve:        Resolve,
	_resolving:      bool,
	_connect:        ^http3.Client_Connect,
	_request:        http3.Client_Request,
	_watch:          Datagram_Socket,
	_watched:        bool,
	_status:         int,
	_headers:        []http.Header,
	_header_storage: []u8,
	_step:           H3_Client_Tunnel_Step,
	_step_user:      rawptr,
	_step_again:     bool,
	_step_done:      bool,
	// A read freed input or a write queued output: the lane needs another
	// pass to take in what waits behind the input, or to send the output.
	_again:          bool,
	_readiness:      H3_Readiness,
	_finished:       bool,
	_reset_sent:     bool,
	_wake_at:        Deadline,
	_error:          Error,
	_failure:        H3_Failure_Detail,
}

// Steps a session over a client tunnel on the tunnel's task, from
// h3_tunnel_resume, whenever the tunnel's readiness changes, at a deadline set
// with h3_tunnel_wake_at, and once more when it closes. .Done ends the
// tunnel's output and detaches it; .Yield runs it again in this resume.
H3_Client_Tunnel_Step :: #type proc(t: ^H3_Client_Tunnel, user: rawptr) -> Resume_Result

// Prepares a pool, shared by every task that runs exchanges on it.
// .Invalid_Config for settings the capsule refuses and for limits out of
// range.
h3_pool_init :: proc(p: ^H3_Pool, config: H3_Pool_Config) -> Error {
	if p == nil {
		return General_Error.Invalid_Config
	}

	if p._self != nil {
		return General_Error.Already_Initialized
	}

	settings, valid := h3_pool_config_resolve(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	allocator := settings.allocator
	p^ = {}
	pool_config := http3.Pool_Config {
		max_lanes            = settings.max_lanes,
		idle                 = settings.idle,
		nonblocking          = true,
		receive_buffer_bytes = settings.receive_buffer_bytes,
	}

	if http3.pool_init(&p._pool, pool_config, allocator) != .None {
		p^ = {}
		return General_Error.Invalid_Config
	}

	p._config = settings
	p._allocator = allocator
	p._self = p

	return {}
}

// Closes every lane (each says so to its server) and frees the system roots.
// p is zero after it. Every exchange and tunnel on the pool must have ended
// first (h3_exchange_destroy, or a tunnel closed): while one has not, nothing is
// closed and the result is .Task_Busy. While the pool's keeper (the task that
// serves its idle lanes, see H3_Pool) runs, the call cancels it and returns
// .Task_Busy with nothing closed: retry until it returns nil. A retry is safe
// from any thread, one call at a time. On a task, retry on a later resume,
// since the keeper may need the same worker to end:
//
//	if async.h3_pool_destroy(pool) == .Task_Busy {
//		return .Yield
//	}
//
// From a thread outside the runtime, sleep between tries:
//
//	for async.h3_pool_destroy(pool) == .Task_Busy {
//		time.sleep(time.Millisecond)
//	}
//
// An on_done runs once, so it cannot retry: destroy the pool from a task as
// above, or from a thread once the runtime stopped (the keeper has ended then
// and the first call closes the pool). A caller that ignores .Task_Busy and
// frees p leaves the keeper using freed memory.
h3_pool_destroy :: proc(p: ^H3_Pool) -> Error {
	if p == nil || p._self != p {
		return .Not_Initialized
	}

	if sync.atomic_load(&p._users) > 0 {
		return .Task_Busy
	}

	sync.lock(&p._mutex)
	if sync.atomic_load(&p._keepers) > 0 {
		for &k in p._keeper_records {
			if k._live {
				_ = cancel(k._runtime, &k._task)
			}
		}

		sync.unlock(&p._mutex)
		return .Task_Busy
	}

	http3.pool_close(&p._pool)
	if p._have_system_roots {
		cert_pool_destroy(&p._system_roots)
	}

	sync.unlock(&p._mutex)
	p^ = {}

	return {}
}

// Under p._mutex, after a lane was given back, or an exchange or tunnel
// began: the keeper serves the lanes no exchange or tunnel holds by their
// earliest timer (http3.pool_next_wait). It is woken (it parks while no lane
// is idle, so a wake always reaches it) and so watches a lane given back.
// When none runs, or the current one ends (cancelled, or its runtime stops
// and refuses the wake), a new one is started on r, the runtime the caller
// runs on, in a record the last keeper does not hold.
h3_keeper_arm :: proc(p: ^H3_Pool, r: ^Runtime) {
	h3_keeper_drop_held(p)
	wait, armed := http3.pool_next_wait(&p._pool)

	if !armed {
		return
	}

	at := time.tick_add(rt.clock_tick(), wait)

	if k := p._keeper; k != nil && k._live && !rt.cancelled(&k._task) {
		// It keeps its own time unless this lane's is earlier.
		if k._parked || time.tick_diff(at, k._at) > 0 {
			k._at = at
		}

		if wake(k._runtime, &k._task) {
			return
		}
	}

	for &k in p._keeper_records {
		if !k._busy {
			h3_keeper_spawn(p, &k, r, at)
			return
		}
	}

	// Both records are ending keepers: the idle lanes wait for their next
	// exchange, or the next lane given back.
}

// Under p._mutex: registers keeper k on r and makes it the current one. A
// runtime that refuses it (stopping, or at its task capacity) leaves the
// idle lanes to their next exchange, as before the keeper existed.
h3_keeper_spawn :: proc(p: ^H3_Pool, k: ^H3_Keeper, r: ^Runtime, at: time.Tick) {
	assert(!k._busy)
	k^ = {
		_task = {
			data      = k,
			resume    = h3_keeper_resume,
			on_cancel = h3_keeper_cancel,
			on_done   = h3_keeper_done,
		},
		_pool = p,
		_runtime = r,
		_at = at,
	}

	sync.atomic_add(&p._keepers, 1)
	if spawn(r, &k._task) != nil {
		sync.atomic_sub(&p._keepers, 1)
		return
	}

	k._busy, k._live = true, true
	p._keeper = k
}

// Under p._mutex, as an exchange or tunnel takes a lane: every keeper drops
// its watch of each held lane now, so the holder's own watch never needs a
// second io slot. A watch closes from another task unless its keeper runs
// (between its unlock of the pool and its return, or sleeping off a held
// lock): it is then marked, and the caller's h3_pool_unlock closes it once
// the pool's lock is released, so nothing waits for the keeper while holding
// the lock.
h3_keeper_drop_held :: proc(p: ^H3_Pool) {
	for &slot, i in p._pool.slots {
		if slot.holds == 0 {
			continue
		}

		for &k in p._keeper_records {
			if h3_keeper_watch_drop(&k._watches[i]) {
				p._drops_pending = true
			}
		}
	}
}

// Under p._mutex: closes a watch, from any task. True when its keeper runs and
// it could not: it stays marked (_drop).
h3_keeper_watch_drop :: proc(w: ^H3_Keeper_Watch) -> (busy: bool) {
	if !w._watched {
		return false
	}

	if close(w._socket) == .Task_Busy {
		w._drop = true
		return true
	}

	w^ = {}

	return false
}

// Unlocks the pool, then closes the keeper watches a take marked: each is
// tried under the lock, and the wait for a running keeper happens without it.
h3_pool_unlock :: proc(p: ^H3_Pool) {
	pending := p._drops_pending
	sync.unlock(&p._mutex)

	for spins := 0; pending; spins += 1 {
		if spins < 64 {
			sync.cpu_relax()
		} else {
			time.sleep(50 * time.Microsecond)
		}

		sync.lock(&p._mutex)
		pending = false
		for &k in p._keeper_records {
			for &w in k._watches {
				if w._drop && h3_keeper_watch_drop(&w) {
					pending = true
				}
			}
		}

		p._drops_pending = pending
		sync.unlock(&p._mutex)
	}
}

// Under p._mutex, on the watch's own keeper: closes it.
h3_keeper_watch_close :: proc(w: ^H3_Keeper_Watch) {
	if w._watched {
		// A socket the runtime already let go (its stop) has nothing left
		// to close.
		_ = close(w._socket)
	}

	w^ = {}
}

// A keeper that found the pool's lock held sleeps instead of spinning its
// worker: 50 µs, doubling to 5 ms while the lock stays held.
h3_keeper_contended :: proc(k: ^H3_Keeper) -> Resume_Result {
	sync.atomic_add(&k._contended, 1)
	k._backoff = clamp(2 * k._backoff, 50 * time.Microsecond, 5 * time.Millisecond)
	error := sleep_until(k._runtime, deadline_after(k._runtime, k._backoff))

	if error == .Pending {
		return .Waiting
	}

	return .Yield
}

// One pass of a keeper: once its time came, or one of the idle lanes' sockets
// it waits on is readable, pool_maintain serves the idle lanes (their input,
// timers and output); then it waits on their sockets until the earliest
// timer among them. While no lane is idle and open it parks, with nothing
// armed, until a lane given back wakes it (h3_keeper_arm): it never ends by
// itself. It ends when cancelled (h3_pool_destroy, or its runtime stopping).
h3_keeper_resume :: proc(data: rawptr) -> Resume_Result {
	k := cast(^H3_Keeper)data
	p := k._pool

	// Never blocked on the pool's lock while running: a holder of the lock
	// may be closing this keeper's watches (h3_keeper_drop_held), which a
	// running keeper refuses.
	if !sync.try_lock(&p._mutex) {
		return h3_keeper_contended(k)
	}

	k._passes += 1
	k._backoff = 0

	if p._keeper != k {
		// A newer keeper serves the pool: this one only waits for its
		// cancel.
		h3_keeper_unwatch(k)
		sync.unlock(&p._mutex)
		return .Waiting
	}

	now := rt.clock_tick()
	served := false
	input := h3_keeper_watch(k)

	if input || time.tick_diff(k._at, now) >= 0 {
		bound := time.time_add(rt.clock_wall(), http3.CLIENT_MAX_WAIT)
		// A lane that fails in it ends; the pass serves the others.
		_ = http3.pool_maintain(&p._pool, bound)
		served = true
	}

	wait, armed := http3.pool_next_wait(&p._pool)
	k._parked = !armed

	if !armed {
		h3_keeper_unwatch(k)
		sync.unlock(&p._mutex)
		return .Waiting
	}

	// Watches follow the pass: a lane it closed gives its duplicate, port
	// and io slot back now, and input that arrived meanwhile is taken next.
	if served && h3_keeper_watch(k) {
		sync.unlock(&p._mutex)
		return .Yield
	}

	if served && wait <= 0 {
		// A timer is due right after the pass that served it: nothing the
		// pass could do moved it. The keeper looks again a millisecond
		// later rather than at once, which would spin.
		wait = time.Millisecond
	}

	k._at = time.tick_add(now, wait)
	r := k._runtime
	sync.unlock(&p._mutex)

	error := sleep_until(r, deadline_after(r, wait))

	if error == .Pending {
		return .Waiting
	}

	assert(error == nil, "the keeper sleeps on its own runtime")

	return .Yield
}

// Under p._mutex, on keeper k: watches the socket of every open lane no
// exchange or tunnel holds whose handshake completed, and of no other, and
// waits for each to be readable, and writable too while the lane holds a
// datagram its socket refused. True when one is ready now. A lane whose
// socket cannot be watched (the runtime's io_capacity is spent) is served at
// its timers only.
h3_keeper_watch :: proc(k: ^H3_Keeper) -> (ready: bool) {
	p := k._pool

	for &slot, i in p._pool.slots {
		w := &k._watches[i]
		c := slot.client
		_, open := http3.client_socket(c)
		want := open && slot.holds == 0 && c.adopted

		if w._watched && (w._drop || !want || w._lane != slot.lane) {
			h3_keeper_watch_close(w)
		}

		if !want {
			continue
		}

		if !w._watched {
			if h3_watch_open(&w._socket, &w._watched, &k._task, c) != nil {
				continue
			}

			w._lane = slot.lane
		}

		switch wait_datagram(w._socket, true, c.pending_output.n > 0) {
		case nil:
			ready = true
		case .Pending:
		case:
			// A watch that cannot wait is dropped; the lane's timers serve
			// it.
			h3_keeper_watch_close(w)
		}
	}

	return
}

// Under p._mutex, on keeper k: closes every watch it holds.
h3_keeper_unwatch :: proc(k: ^H3_Keeper) {
	for &w in k._watches {
		h3_keeper_watch_close(&w)
	}
}

// The keeper was cancelled: it closes its watches and ends without another
// pass.
h3_keeper_cancel :: proc(data: rawptr) -> Resume_Result {
	k := cast(^H3_Keeper)data
	p := k._pool

	// As h3_keeper_resume: never blocked on the pool's lock while running.
	if !sync.try_lock(&p._mutex) {
		return h3_keeper_contended(k)
	}

	h3_keeper_unwatch(k)
	k._live = false
	sync.unlock(&p._mutex)

	return .Done
}

// The keeper's last callback: its record is free again. Its last touch of the
// pool is the count h3_pool_destroy waits on.
h3_keeper_done :: proc(data: rawptr) {
	k := cast(^H3_Keeper)data
	p := k._pool
	sync.lock(&p._mutex)
	assert(!k._live)
	k._busy = false
	if p._keeper == k {
		p._keeper = nil
	}

	sync.unlock(&p._mutex)
	sync.atomic_sub(&p._keepers, 1)
}

// Begins request on p from task, which then owns x. content_length is the
// body's length, or -1 when unknown (no content-length is sent then); the
// body is pushed with h3_exchange_write and ended with h3_exchange_finish (also
// for a request without one). request.url must be https (a wss URL is refused
// as ws is: http.url_is_websocket, .Invalid_URL); request.body and
// request.trailers are ignored. dial says where to connect: host and port,
// the deadline (required: it bounds DNS, the handshake and the exchange), DNS
// and the address policy; from dial.tls the server name (else dial.host),
// roots (nil: the system's, loaded once per pool), client certificates and a
// session cache. ALPN is always h3.
//
// When a lane already serves the origin no name is resolved: the request goes
// on that lane, and only if it can no longer take it is dial.host resolved
// (and the address policy run) for a new connection. On error x holds only
// its failure (h3_exchange_failure): .Invalid_Config for a request HTTP/3 or
// the capsule refuses; .Capacity when every lane of the pool is held by an
// exchange or tunnel, as the HTTP/1.1 and HTTP/2 clients refuse a request
// that would wait past max_queued: a held lane takes nothing else, and the
// pool has no queue. A lane given back meanwhile (DNS still resolving) can
// still be taken, or found held again: then the exchange fails with
// .Capacity from h3_exchange_resume.
h3_exchange_begin :: proc(
	p: ^H3_Pool,
	x: ^H3_Exchange,
	task: ^Task,
	request: ^http.Request,
	content_length: i64,
	dial: Dial_Config,
) -> Error {
	if p == nil || x == nil || request == nil || task == nil || task.runtime == nil {
		return General_Error.Invalid_Config
	}

	if p._self != p {
		return .Not_Initialized
	}

	if x._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	if content_length < -1 {
		return h3_exchange_begin_failed(x, General_Error.Invalid_Config, {})
	}

	if url, parsed := http.url_parse(request.url); parsed == nil && http.url_is_websocket(url) {
		// A WebSocket URL parses, but it is not an HTTP request.
		return h3_exchange_begin_failed(x, General_Error.Invalid_Config, { http = .Invalid_URL })
	}

	x^ = {
		_self           = x,
		_pool           = p,
		_task           = task,
		_runtime        = task.runtime,
		_allocator      = p._allocator,
		_method         = request.method,
		_content_length = content_length,
		_idle_timeout   = p._config.body_idle_timeout,
	}

	context.allocator = x._allocator
	sync.atomic_add(&p._users, 1)

	if error, tls := h3_target_init(&x._target, p, task.runtime, dial); error != nil {
		h3_exchange_free(x)
		return h3_exchange_begin_failed(x, error, { tls = tls })
	}

	pushed_length, built := h3_exchange_fields(x, request^, content_length)

	if built != nil {
		h3_exchange_free(x)
		// x holds nothing, but h3_exchange_failure still says why.
		error: Error = General_Error.Invalid_Config
		if allocation, failed := built.(mem.Allocator_Error); failed {
			error = allocation
		}

		return h3_exchange_begin_failed(x, error, { http = built })
	}

	out, out_error := make([]u8, H3_UPLOAD_BUFFER, x._allocator)
	input, in_error := make([]u8, H3_RESPONSE_BUFFER, x._allocator)
	x._out, x._in = out, input
	if out_error != nil || in_error != nil {
		h3_exchange_free(x)
		cause := out_error if out_error != nil else in_error

		return h3_exchange_begin_failed(x, cause, {})
	}

	x._upload = {
		data           = x,
		content_length = pushed_length,
		next           = h3_upload_next,
		trailers       = h3_upload_trailers,
	}

	x._sink = {
		data  = x,
		write = h3_sink_write,
	}

	x._request.upload = &x._upload
	x._request.body_sink = &x._sink
	x._request.max_response_bytes = int(p._config.max_response_body_bytes)
	x._request.qpack = p._config.qpack
	x._request.max_head_bytes = p._config.max_head_bytes
	x._request.max_informational = p._config.max_informational
	x._request.ecn = p._config.ecn
	h3_target_request(&x._target, &x._request)
	if !http3.client_request_valid(x._request) {
		h3_exchange_free(x)
		return h3_exchange_begin_failed(x, General_Error.Invalid_Config, {})
	}

	// A lane that serves the origin takes the request with no name resolved.
	sync.lock(&p._mutex)
	if http3.pool_lanes_held(&p._pool) {
		// Every lane is held: the request would find none after resolving
		// its name either. Refused now, as a full TCP queue refuses one.
		h3_pool_unlock(p)
		h3_exchange_free(x)
		return h3_exchange_begin_failed(x, .Capacity, { client = .Capacity })
	}

	target := &x._target
	hit := http3.pool_lookup(&p._pool, target.name, target.port, x._request, target.roots)

	if hit {
		e := http3.pool_exchange_begin(
			&p._pool,
			&x._px,
			{ port = target.port },
			target.name,
			x._request,
			target.roots,
			deadline_to_time(x._runtime, target.deadline),
			true,
			x,
		)
		// The lane taken leaves the keeper's watch; a begin that took none
		// may have closed or opened one.
		h3_keeper_arm(p, x._runtime)
		if e == .None {
			x._begun = true
			x._state = .Running
		} else if e != .Capacity {
			h3_pool_unlock(p)
			h3_exchange_free(x)
			return h3_exchange_begin_failed(x, h3_client_error(e), { client = e })
		}
	}

	h3_pool_unlock(p)
	if x._begun {
		return {}
	}

	if error := resolve_begin(&x._resolve, task, dial); error != nil {
		h3_exchange_free(x)
		return h3_exchange_begin_failed(x, error, {})
	}

	x._resolving = true
	x._state = .Resolving

	return {}
}

// One resume of the exchange's task: resolves, then moves the exchange on
// its lane until the lane's socket is empty, then waits on the socket and the
// lane's next timer. .Done once the exchange ended (its response complete,
// or failed): the rest of the body is read from the facade's buffer, with no
// I/O. Return its result from the task's resume.
h3_exchange_resume :: proc(x: ^H3_Exchange) -> Resume_Result {
	if x == nil || x._self != x {
		return .Done
	}

	if !owner_resume(x._task, "h3_exchange_resume") {
		return .Done
	}

	context.allocator = x._allocator

	if x._state == .Resolving {
		addresses, error := resolve_finish(&x._resolve)

		if error == .Pending {
			if resolve_wait(&x._resolve) == .Pending {
				return .Waiting
			}

			return .Yield
		}

		if error == nil && len(addresses) == 0 {
			error = net.Resolve_Error.Unable_To_Resolve
		}

		if error != nil {
			h3_exchange_fail(x, error, .None)
			return .Done
		}

		address := addresses[0]
		resolve_destroy(&x._resolve)
		x._resolving = false
		p := x._pool
		target := &x._target
		sync.lock(&p._mutex)
		e := http3.pool_exchange_begin(
			&p._pool,
			&x._px,
			address,
			target.name,
			x._request,
			target.roots,
			deadline_to_time(x._runtime, target.deadline),
			false,
			x,
		)
		// The lane taken leaves the keeper's watch; a begin that took none
		// may have closed or opened one.
		h3_keeper_arm(p, x._runtime)
		h3_pool_unlock(p)
		if e != .None {
			h3_exchange_fail(x, h3_client_error(e), e)
			return .Done
		}

		x._begun = true
		x._state = .Running
	}

	if x._state != .Running {
		return .Done
	}

	p := x._pool
	sync.lock(&p._mutex)
	done, idle, e := http3.pool_exchange_step(&x._px)
	c := x._px.client
	reset_code: Maybe(u64)
	if c != nil {
		reset_code = c.reset_code
		x._on_wire = x._on_wire || c.request_on_wire
		if !x._head {
			if status, ready := http3.client_response_status(c); ready {
				h3_exchange_on_head(x, c, status)
			}
		}

		x._started = x._started || x._head || c.informational > 0
	}

	if x._state == .Done {
		// h3_exchange_on_head failed: the exchange ended, so it gives its lane
		// back now rather than at h3_exchange_destroy.
		http3.pool_exchange_end(&x._px)
		h3_keeper_arm(p, x._runtime)
		x._begun = false
		h3_pool_unlock(p)
		h3_watch_close(&x._watch, &x._watched)
		return .Done
	}

	if done {
		if e == .None && c != nil {
			h3_exchange_on_trailers(x, c)
			x._in_end = x._error == nil
		}

		// Read under the lock: once the lane is given back another exchange
		// may begin on it.
		too_many := e == .Capacity && http3.client_informational_exceeded(c)
		lane_lost := e != .None && c != nil && h3_exchange_lane_lost(x, c)
		http3.pool_exchange_end(&x._px)
		h3_keeper_arm(p, x._runtime)
		x._begun = false
		h3_pool_unlock(p)
		h3_watch_close(&x._watch, &x._watched)
		if e != .None {
			first := x._error == nil
			code, reset := reset_code.?
			h3_exchange_fail(x, h3_client_error(e), e, code if reset else 0)
			if first {
				x._failure.lane_lost = lane_lost
			}

			if first && too_many {
				// Too many 1xx heads: the HTTP-level reason the HTTP/1.1 and
				// HTTP/2 clients report for it.
				x._failure.http = .Too_Many_Informational
			}
		}

		x._state = .Done
		return .Done
	}

	// The body idle clock is checked on every pass, whether the lane found
	// its socket empty or not: a body octet that arrived in this pass
	// stopped it already (h3_sink_write), and a pass that only took other
	// datagrams (a flood of PINGs, of duplicates, of junk) is time the body
	// stayed silent. Checked only on a pass that found the socket empty, as
	// it was, a peer that never let the socket empty was never charged.
	if idle_clock_expired(&x._idle, x._runtime) {
		// The body stayed silent past body_idle_timeout while the caller
		// waited for it: the request is reset and its lane given back.
		h3_pool_unlock(p)
		h3_exchange_release(x)
		h3_exchange_fail(x, .Deadline_Exceeded, .Deadline)
		return .Done
	}

	if !idle {
		h3_pool_unlock(p)
		return .Yield
	}

	if !x._watched {
		if error := h3_watch_open(&x._watch, &x._watched, x._task, c); error != nil {
			if x._begun {
				http3.pool_exchange_end(&x._px)
				h3_keeper_arm(p, x._runtime)
				x._begun = false
			}

			h3_pool_unlock(p)
			h3_exchange_fail(x, error, .None)
			return .Done
		}
	}

	wait, armed, write := http3.client_next_wait(c)
	h3_pool_unlock(p)

	result, error := h3_wait(
		x._runtime,
		x._watch,
		x._watched,
		wait,
		armed,
		write,
		idle_clock_deadline(&x._idle, x._runtime),
	)

	if error != nil {
		h3_exchange_release(x)
		h3_exchange_fail(x, error, .None)
		return .Done
	}

	return result
}

// Queues a prefix of data as request body and returns its length: as much as
// the facade's buffer takes now. .Pending: the buffer is full (the exchange's
// resume sends it). .Invalid_Config past the declared content length;
// .Wrong_Phase after h3_exchange_finish; .Handle_Closed once the exchange ended; the
// exchange's error once it failed.
h3_exchange_write :: proc(x: ^H3_Exchange, data: []u8) -> (int, Error) {
	if error := h3_exchange_check(x); error != nil {
		return 0, error
	}

	if x._error != nil {
		return 0, x._error
	}

	if x._finished {
		return 0, .Wrong_Phase
	}

	if x._state == .Done {
		return 0, .Handle_Closed
	}

	if x._content_length >= 0 && i64(len(data)) > x._content_length - x._written {
		return 0, General_Error.Invalid_Config
	}

	n := copy(x._out[x._out_n:], data)
	x._out_n += n
	x._written += i64(n)
	if n == 0 && len(data) > 0 {
		return 0, .Pending
	}

	return n, {}
}

// Ends the request body, with trailers (names lowercased, values without the
// SP and HTAB at either end, checked as HTTP fields; nil for none). Names and values are copied
// into the exchange, which sends them later: the caller may free what it passed as soon as the call
// returns. .Wrong_Phase when the body is shorter than the declared content
// length; .Invalid_Config when a trailer is invalid.
h3_exchange_finish :: proc(x: ^H3_Exchange, trailers: []http.Header = nil) -> Error {
	if error := h3_exchange_check(x); error != nil {
		return error
	}

	if x._error != nil {
		return x._error
	}

	if x._finished {
		return {}
	}

	if x._content_length >= 0 && x._written != x._content_length {
		return .Wrong_Phase
	}

	if len(trailers) > 0 {
		bytes := 0

		for header in trailers {
			bytes += len(header.name) + len(header.value)
		}

		fields, fields_error := make([]http3.Field, len(trailers), x._allocator)
		names, names_error := make([]u8, bytes, x._allocator)

		if fields_error != nil || names_error != nil {
			delete(fields, x._allocator)
			delete(names, x._allocator)
			cause := fields_error if fields_error != nil else names_error

			return cause
		}

		used := 0

		for header, i in trailers {
			start := used

			for c in transmute([]u8)header.name {
				names[used] = c + 32 if c >= 'A' && c <= 'Z' else c
				used += 1
			}

			name := string(names[start:used])
			value := http.header_value_trim(header.value)

			if !http.header_name_valid(name) || !http.header_value_valid(value) {
				delete(fields, x._allocator)
				delete(names, x._allocator)
				return General_Error.Invalid_Config
			}

			value_start := used
			used += copy(names[used:], value)
			fields[i] = { name, string(names[value_start:used]), false }
		}

		x._request_trailers, x._trailer_names = fields, names
	}

	x._finished = true

	return {}
}

// The response head once it arrived. .Pending before it; the exchange's
// error when it failed first.
h3_exchange_head :: proc(x: ^H3_Exchange) -> (H3_Response, Error) {
	if error := h3_exchange_check(x); error != nil {
		return {}, error
	}

	if x._head {
		return x._response, {}
	}

	if x._error != nil {
		return {}, x._error
	}

	if x._state == .Done {
		return {}, .Handle_Closed
	}

	return {}, .Pending
}

// Reads response body bytes into buffer and returns their count, decoded
// when the response's coding is one the pool decodes. .Pending: nothing yet
// (the exchange's resume brings more). .EOF: the body ended. The
// exchange's error once it failed.
h3_exchange_read :: proc(x: ^H3_Exchange, buffer: []u8) -> (int, Error) {
	if error := h3_exchange_check(x); error != nil {
		return 0, error
	}

	if x._error != nil {
		return 0, x._error
	}

	if !x._head {
		if x._state == .Done {
			return 0, .Handle_Closed
		}

		return 0, .Pending
	}

	if x._decoding {
		n, read := h3_exchange_decode(x, buffer)

		if read == .Pending {
			h3_exchange_idle_arm(x)
		}

		return n, read
	}

	n := copy(buffer, x._in[x._in_at:x._in_n])
	x._in_at += n
	if n > 0 {
		return n, {}
	}

	if x._in_end {
		return 0, .EOF
	}

	if len(buffer) == 0 {
		return 0, {}
	}

	h3_exchange_idle_arm(x)

	return 0, .Pending
}

// A body read found nothing: the body idle timer starts, unless it runs or
// the exchange no longer runs on its lane.
h3_exchange_idle_arm :: proc(x: ^H3_Exchange) {
	if !x._idle.armed && x._idle_timeout > 0 && x._state == .Running && !x._in_end {
		idle_clock_arm(&x._idle, x._runtime, x._idle_timeout)
	}
}

// The response trailers once the response completed; nil before or without
// any. They live until h3_exchange_destroy.
h3_exchange_trailers :: proc(x: ^H3_Exchange) -> []http.Header {
	if x != nil && x._self == x && !owner_or_idle(x._task, "h3_exchange_trailers") {
		return nil
	}

	if h3_exchange_check(x) != nil {
		return nil
	}

	return x._trailers
}

// Whether any request bytes may have reached the server, and whether a
// response head, 1xx included, arrived (as h2_exchange_sent). Nothing on the wire means the request
// can be sent again elsewhere.
h3_exchange_sent :: proc(x: ^H3_Exchange) -> (on_wire: bool, response_started: bool) {
	if x != nil && x._self == x && !owner_or_idle(x._task, "h3_exchange_sent") {
		return false, false
	}

	if h3_exchange_check(x) != nil {
		return false, false
	}

	return x._on_wire, x._started
}

// Why the exchange failed, its most specific cause (h3_failure_cause); nil
// while it has not. After h3_exchange_begin failed, why it did (x holds
// nothing else) until h3_exchange_destroy or the next begin.
h3_exchange_failure :: proc(x: ^H3_Exchange) -> Error {
	return h3_failure_cause(h3_exchange_detail(x, "h3_exchange_failure"))
}

// The HTTP/3 error code of the server's reset of the request stream (an
// HTTP/3 application error code: H3_REQUEST_REJECTED for a refused request),
// zero when it did not reset it.
h3_exchange_peer_code :: proc(x: ^H3_Exchange) -> u64 {
	return h3_exchange_detail(x, "h3_exchange_peer_code").peer_code
}

// True when the server did not process the request (it refused it before
// processing, or the request never reached it): it is safe to retry elsewhere.
h3_exchange_not_processed :: proc(x: ^H3_Exchange) -> bool {
	return h3_exchange_detail(x, "h3_exchange_not_processed").not_processed
}

h3_exchange_detail :: proc(x: ^H3_Exchange, name: string) -> H3_Failure_Detail {
	if x == nil {
		return {}
	}

	if x._self == x && !owner_or_idle(x._task, name) {
		return {}
	}

	failure := x._failure
	failure.error = x._error

	return failure
}

// A begin that failed after x was set up: x is freed (zero) but keeps the
// failure, which h3_exchange_failure returns.
h3_exchange_begin_failed :: proc(
	x: ^H3_Exchange,
	error: Error,
	failure: H3_Failure_Detail,
) -> Error {
	x._error = error
	x._failure = failure

	return error
}

// Abandons the exchange: a request still running is reset (CANCEL), its lane
// given back, and later calls fail with .Host_Cancelled. End it afterwards as
// usual.
h3_exchange_cancel :: proc(x: ^H3_Exchange) {
	if x != nil && x._self == x && !owner_or_idle(x._task, "h3_exchange_cancel") {
		return
	}

	if h3_exchange_check(x) != nil || x._state == .Done {
		return
	}

	h3_exchange_release(x)
	h3_exchange_fail(x, .Host_Cancelled, .Cancelled)
}

// Frees the exchange on its task (cancelling it first when it still runs).
// x is zero after it.
h3_exchange_destroy :: proc(x: ^H3_Exchange) {
	if x == nil || x._self != x {
		return
	}

	if !owner_or_idle(x._task, "h3_exchange_destroy") {
		return
	}

	h3_exchange_release(x)
	h3_exchange_free(x)
}

// Opens an RFC 9220 tunnel on p from task: an extended CONNECT with
// :protocol protocol (a token such as "websocket") to authority and path,
// with headers (lowercased and checked as in http.request_fields). dial as in
// h3_exchange_begin; its deadline bounds the open, not the open tunnel. The
// task then returns h3_tunnel_resume on every resume; h3_tunnel_response
// gives the answer once it came. The lane's server must enable the CONNECT
// protocol (RFC 9220), or the tunnel fails .Invalid_Config.
h3_tunnel_open :: proc(
	p: ^H3_Pool,
	t: ^H3_Client_Tunnel,
	task: ^Task,
	authority, path, protocol: string,
	headers: []http.Header,
	dial: Dial_Config,
) -> Error {
	if p == nil || t == nil || task == nil || task.runtime == nil || protocol == "" {
		return General_Error.Invalid_Config
	}

	if p._self != p {
		return .Not_Initialized
	}

	if t._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	t^ = {
		_self      = t,
		_pool      = p,
		_task      = task,
		_runtime   = task.runtime,
		_allocator = p._allocator,
		_readiness = { readable = -1 },
	}

	context.allocator = t._allocator
	sync.atomic_add(&p._users, 1)
	if error, tls := h3_target_init(&t._target, p, task.runtime, dial); error != nil {
		h3_tunnel_free(t)
		t._error = error
		t._failure = { tls = tls }
		return error
	}

	url, url_error := strings.concatenate({ "https://", authority, path }, t._allocator)

	if url_error != nil {
		h3_tunnel_free(t)
		t._error = url_error
		return url_error
	}

	request := http.Request {
		method  = .GET,
		url     = url,
		headers = headers,
	}

	built := h3_target_fields(&t._target, request, -1, protocol, "")
	delete(url, t._allocator)
	if built != nil {
		h3_tunnel_free(t)
		// t holds nothing, but h3_tunnel_failure still says why.
		t._failure.http = built
		t._error = General_Error.Invalid_Config
		if allocation, failed := built.(mem.Allocator_Error); failed {
			t._error = allocation
		}

		return t._error
	}

	connect, connect_error := new(http3.Client_Connect, t._allocator)

	if connect_error != nil {
		h3_tunnel_free(t)
		t._error = connect_error
		return t._error
	}

	t._connect = connect
	t._request.qpack = p._config.qpack
	t._request.max_head_bytes = p._config.max_head_bytes
	t._request.max_informational = p._config.max_informational
	t._request.ecn = p._config.ecn
	h3_target_request(&t._target, &t._request)

	sync.lock(&p._mutex)
	target := &t._target

	if http3.pool_lookup(&p._pool, target.name, target.port, t._request, target.roots, true) {
		e := http3.pool_connect_begin(
			&p._pool,
			{ port = target.port },
			target.name,
			t._request,
			target.roots,
			deadline_to_time(t._runtime, target.deadline),
			t._connect,
			true,
			t,
		)
		// The lane taken leaves the keeper's watch; a begin that took none
		// may have closed or opened one.
		h3_keeper_arm(p, t._runtime)
		if e == .None {
			t._state = .Running
		} else if e != .Capacity {
			h3_pool_unlock(p)
			h3_tunnel_free(t)
			// t holds nothing, but h3_tunnel_failure still says why.
			t._error = h3_client_error(e)
			t._failure.client = e
			return t._error
		}
	}

	h3_pool_unlock(p)
	if t._state == .Running {
		return {}
	}

	if error := resolve_begin(&t._resolve, task, dial); error != nil {
		h3_tunnel_free(t)
		t._error = error
		return error
	}

	t._resolving = true
	t._state = .Resolving

	return {}
}

// One resume of the tunnel's task: resolves, opens, then moves the tunnel's
// lane on, runs the attached step (on readiness changes and at the deadline
// of h3_tunnel_wake_at) and waits on the lane's socket and timers. .Done once
// the tunnel closed (both sides finished, a reset, or a failure: see
// h3_tunnel_read); everything it held is freed by then.
h3_tunnel_resume :: proc(t: ^H3_Client_Tunnel) -> Resume_Result {
	if t == nil || t._self != t {
		return .Done
	}

	if !owner_resume(t._task, "h3_tunnel_resume") {
		return .Done
	}

	context.allocator = t._allocator

	if t._state == .Resolving {
		addresses, error := resolve_finish(&t._resolve)

		if error == .Pending {
			if resolve_wait(&t._resolve) == .Pending {
				return .Waiting
			}

			return .Yield
		}

		if error == nil && len(addresses) == 0 {
			error = net.Resolve_Error.Unable_To_Resolve
		}

		if error != nil {
			h3_tunnel_close(t, error, .None)
			return .Done
		}

		address := addresses[0]
		resolve_destroy(&t._resolve)
		t._resolving = false
		p := t._pool
		target := &t._target
		sync.lock(&p._mutex)
		e := http3.pool_connect_begin(
			&p._pool,
			address,
			target.name,
			t._request,
			target.roots,
			deadline_to_time(t._runtime, target.deadline),
			t._connect,
			false,
			t,
		)
		// The lane taken leaves the keeper's watch; a begin that took none
		// may have closed or opened one.
		h3_keeper_arm(p, t._runtime)
		h3_pool_unlock(p)
		if e != .None {
			h3_tunnel_close(t, h3_client_error(e), e)
			return .Done
		}

		t._state = .Running
	}

	if t._state != .Running {
		return .Done
	}

	for pass in 0 ..< H3_PASSES {
		p := t._pool
		sync.lock(&p._mutex)
		ready, idle, e := http3.client_connect_poll(
			t._connect,
			deadline_to_time(t._runtime, t._target.deadline),
		)

		if ready && t._headers == nil && t._status == 0 && !h3_tunnel_head(t) {
			h3_pool_unlock(p)
			h3_tunnel_close(t, mem.Allocator_Error.Out_Of_Memory, .None)
			return .Done
		}

		if e != .None {
			h3_pool_unlock(p)
			// While the tunnel opens, the capsule's Invalid_Request is the
			// server not enabling extended CONNECT: .Unsupported_Operation.
			error := Error(.Unsupported_Operation) if e == .Invalid_Request else h3_client_error(e)
			h3_tunnel_close(t, error, e)
			return .Done
		}

		readiness: H3_Readiness
		ended := false

		if ready {
			stream := http3.client_connect_stream(t._connect)
			readiness = h3_client_tunnel_readiness(t)
			ended =
				readiness.cancelled ||
				stream.fin_sent && readiness.remote_fin && readiness.readable == 0
			if code, reset := stream.reset_code.?; reset && !t._reset_sent {
				// The capsule kept the peer's reset code on the stream.
				t._failure.peer_code = code
			}
		}

		h3_pool_unlock(p)

		if ready {
			if t._wake_at != {} && deadline_expired(t._runtime, t._wake_at) {
				t._wake_at = {}
				t._step_again = true
			}

			changed := readiness != t._readiness
			t._readiness = readiness
			if t._step != nil && !t._step_done && (changed || t._step_again || ended) {
				t._step_again = false
				for call in 0 ..< H3_HANDLER_YIELDS {
					result := t._step(t, t._step_user)

					if t._self != t {
						// The step reset the tunnel.
						return .Done
					}

					if result == .Done {
						t._step_done = true
						_ = h3_client_tunnel_finish(t)
						break
					}

					if result == .Waiting {
						break
					}

					if call == H3_HANDLER_YIELDS - 1 {
						t._step_again = true
					}
				}

				// What the step left is the readiness to compare with: a
				// queue it emptied and the next pass refilled to the same
				// count is a change.
				sync.lock(&p._mutex)
				t._readiness = h3_client_tunnel_readiness(t)
				h3_pool_unlock(p)
			}

			if ended {
				error := Error{}
				failure := http3.Client_Error.None

				if readiness.cancelled {
					// The peer reset the tunnel's stream.
					error = .Peer_Reset
				}

				h3_tunnel_close(t, error, failure)
				return .Done
			}
		}

		again := t._again
		t._again = false
		if h3_tunnel_pass_again(ready, idle, t._step_again, again) {
			if pass == H3_PASSES - 1 {
				t._again = t._again || again
				return .Yield
			}

			continue
		}

		sync.lock(&p._mutex)
		c := t._connect.owner

		if c == nil {
			h3_pool_unlock(p)
			continue
		}

		if !t._watched {
			if error := h3_watch_open(&t._watch, &t._watched, t._task, c); error != nil {
				h3_pool_unlock(p)
				h3_tunnel_close(t, error, .None)
				return .Done
			}
		}

		wait, armed, write := http3.client_next_wait(c)
		h3_pool_unlock(p)

		result, error := h3_wait(t._runtime, t._watch, t._watched, wait, armed, write, t._wake_at)

		if error != nil {
			h3_tunnel_close(t, error, .None)
			return .Done
		}

		return result
	}

	return .Yield
}

// Whether the tunnel's resume takes another pass (and yields once the passes
// are spent) instead of waiting on the lane's socket: the lane has input or
// output left (!idle), a read or write of this pass wants another (again), or
// the attached step asked to run again (step_again). The step runs only once
// the tunnel is ready (the CONNECT answered), so before that its flag is no
// reason to pass again: an attach right after h3_tunnel_open (ws_connect
// does that) would otherwise yield on every resume, a busy loop for the one
// round trip, or the whole deadline against a slow server, that the answer
// takes. The flag stays set and the first ready pass runs the step.
h3_tunnel_pass_again :: proc(ready, idle, step_again, again: bool) -> bool {
	return !idle || (ready && step_again) || again
}

// The server's answer to the tunnel: its status and regular fields
// (lowercase), once it came; 0 and nil before. They live until the tunnel
// closes.
h3_tunnel_response :: proc(t: ^H3_Client_Tunnel) -> (status: int, headers: []http.Header) {
	if t == nil {
		return 0, nil
	}

	if t._self == t && !owner_or_idle(t._task, "h3_tunnel_response") {
		return 0, nil
	}

	if t._self != t {
		// Closed: the status stays, the fields went with the tunnel.
		return t._status, nil
	}

	return t._status, t._headers
}

// Why the tunnel failed or closed, its most specific cause (h3_failure_cause:
// .Handle_Closed for a clean end, .Peer_Reset for the peer's reset); nil while it is
// open. Kept after the tunnel freed itself, after a failed open too.
h3_tunnel_failure :: proc(t: ^H3_Client_Tunnel) -> Error {
	return h3_failure_cause(h3_tunnel_detail(t, "h3_tunnel_failure"))
}

// The HTTP/3 error code of the peer's reset of the tunnel's stream, zero when
// it did not reset it.
h3_tunnel_peer_code :: proc(t: ^H3_Client_Tunnel) -> u64 {
	return h3_tunnel_detail(t, "h3_tunnel_peer_code").peer_code
}

// True when the server refused the tunnel's CONNECT before processing it
// (H3_REQUEST_REJECTED): it is safe to open it elsewhere.
h3_tunnel_not_processed :: proc(t: ^H3_Client_Tunnel) -> bool {
	return h3_tunnel_detail(t, "h3_tunnel_not_processed").not_processed
}

h3_tunnel_detail :: proc(t: ^H3_Client_Tunnel, name: string) -> H3_Failure_Detail {
	if t == nil {
		return {}
	}

	if t._self == t && !owner_or_idle(t._task, name) {
		return {}
	}

	if t._self == t && t._state != .Done {
		return {}
	}

	failure := t._failure
	failure.error = t._error

	return failure
}

// Reads tunnel bytes into buffer. .Pending: nothing buffered yet (also while
// the tunnel opens). .EOF: the peer finished. .Peer_Reset: the peer
// reset the stream. .Handle_Closed: the tunnel closed here.
h3_client_tunnel_read :: proc(t: ^H3_Client_Tunnel, buffer: []u8) -> (int, Error) {
	stream, error := h3_client_tunnel_stream(t)

	if error != nil {
		return 0, error
	}

	p := t._pool
	sync.lock(&p._mutex)
	n, status := http3.connect_read(stream, buffer)
	h3_pool_unlock(p)
	if n > 0 {
		// Room in the input: what the peer sent behind it is parsed on the
		// next pass, which nothing else would ask for.
		t._again = true
	}

	if status == .End {
		// The peer's end, whether or not this side finished.
		return 0, .EOF
	}

	return n, h3_client_tunnel_error(t, status)
}

// Queues a prefix of data on the tunnel and returns its length, as
// h3_server_tunnel_write does.
h3_client_tunnel_write :: proc(t: ^H3_Client_Tunnel, data: []u8) -> (int, Error) {
	stream, error := h3_client_tunnel_stream(t)

	if error != nil {
		return 0, error
	}

	if t._finished {
		return 0, .Handle_Closed
	}

	p := t._pool
	sync.lock(&p._mutex)
	defer h3_pool_unlock(p)
	total := 0

	for total < len(data) {
		n, status := http3.connect_write(stream, data[total:])

		if status == .Pending || (status == .None && n == 0) {
			break
		}

		if status != .None {
			if total > 0 {
				break
			}

			return 0, h3_client_tunnel_error(t, status)
		}

		total += n
	}

	if total == 0 && len(data) > 0 {
		return 0, .Pending
	}

	// The next pass sends it, and the room its flush returns steps the tunnel.
	t._again = true

	return total, {}
}

// Ends the tunnel's output with FIN once the queued bytes left; reading goes
// on until the peer finishes too.
h3_client_tunnel_finish :: proc(t: ^H3_Client_Tunnel) -> Error {
	stream, error := h3_client_tunnel_stream(t)

	if error != nil {
		return error
	}

	if t._finished {
		return {}
	}

	p := t._pool
	sync.lock(&p._mutex)
	status := http3.connect_finish(stream)
	h3_pool_unlock(p)
	if status != .None {
		return h3_client_tunnel_error(t, status)
	}

	t._finished = true
	t._again = true

	return {}
}

// Resets the tunnel's stream with code and closes the tunnel at once: its
// lane is given back and everything it held freed (call it from on_cancel
// too). Unread input is dropped. Call it on the tunnel's task or on no task
// (on_done); a call from another task panics (docs/errors.md, section 4).
h3_client_tunnel_reset :: proc(t: ^H3_Client_Tunnel, code: u64) {
	h3_tunnel_reset_as(t, code, "h3_client_tunnel_reset")
}

// Frees the tunnel, from on_done for example: one that has not closed is
// reset with H3_REQUEST_CANCELLED first, as h3_client_tunnel_reset does. A
// tunnel frees itself once closed, so this does nothing then. Call it on the
// tunnel's task or on no task; a call from another task panics.
h3_tunnel_destroy :: proc(t: ^H3_Client_Tunnel) {
	h3_tunnel_reset_as(t, u64(http3.Error_Code.H3_Request_Cancelled), "h3_tunnel_destroy")
}

h3_tunnel_reset_as :: proc(t: ^H3_Client_Tunnel, code: u64, name: string) {
	if t == nil || t._self != t || !owner_or_idle(t._task, name) {
		return
	}

	if t._connect != nil && t._state == .Running {
		p := t._pool
		sync.lock(&p._mutex)
		http3.connect_reset_code(http3.client_connect_stream(t._connect), code)
		h3_pool_unlock(p)
	}

	t._reset_sent = true
	h3_tunnel_close(t, .Handle_Closed, .None)
}

// The input buffered and not yet read, and whether the peer finished after it.
h3_client_tunnel_readable :: proc(t: ^H3_Client_Tunnel) -> (bytes: int, remote_fin: bool) {
	if t != nil && t._self == t && !owner_or_idle(t._task, "h3_client_tunnel_readable") {
		return 0, false
	}

	stream, error := h3_client_tunnel_stream(t)

	if error != nil {
		return 0, false
	}

	p := t._pool
	sync.lock(&p._mutex)
	readable, _, fin, _ := http3.connect_stream_status(stream)
	h3_pool_unlock(p)

	return readable, fin
}

// The bytes h3_tunnel_write takes now; 0 before the tunnel opened and once
// its output ended.
h3_client_tunnel_writable :: proc(t: ^H3_Client_Tunnel) -> int {
	if t != nil && t._self == t && !owner_or_idle(t._task, "h3_client_tunnel_writable") {
		return 0
	}

	stream, error := h3_client_tunnel_stream(t)

	if error != nil || t._finished {
		return 0
	}

	p := t._pool
	sync.lock(&p._mutex)
	_, writable, _, _ := http3.connect_stream_status(stream)
	h3_pool_unlock(p)

	return writable
}

// Attaches step: h3_tunnel_resume runs it on the tunnel's task whenever the
// tunnel's readiness changes, at its h3_tunnel_wake_at deadline, and once
// more when the tunnel closes. Nil detaches.
h3_client_tunnel_attach :: proc(t: ^H3_Client_Tunnel, step: H3_Client_Tunnel_Step, user: rawptr) {
	if t == nil || t._self != t {
		return
	}

	if !owner_or_idle(t._task, "h3_client_tunnel_attach") {
		return
	}

	t._step, t._step_user = step, user
	t._step_done = false
	t._step_again = true
}

// Steps the tunnel at deadline even when nothing else changes: its resume
// sleeps no later than it, then runs the attached step and clears it. A zero
// Deadline clears it; one already past steps the tunnel on the next resume.
h3_client_tunnel_wake_at :: proc(t: ^H3_Client_Tunnel, deadline: Deadline) {
	if t == nil || t._self != t {
		return
	}

	if !owner_or_idle(t._task, "h3_client_tunnel_wake_at") {
		return
	}

	t._wake_at = deadline
	if deadline != {} && deadline_expired(t._runtime, deadline) {
		t._step_again = true
	}
}

// ---------------------------------------------------------------------------
// Internals.

// Request body bytes the facade buffers ahead of the lane, and response body
// bytes it buffers ahead of h3_exchange_read.
H3_UPLOAD_BUFFER :: 16 * 1024
H3_RESPONSE_BUFFER :: 64 * 1024
// Fields one request carries (the capsule takes 60 besides the pseudo-fields).
H3_REQUEST_FIELDS :: 64
H3_REQUEST_NAMES :: 8 * 1024

H3_Client_State :: enum {
	Idle,
	Resolving,
	Running,
	Done,
}

// Where an exchange or tunnel goes, and its request's strings and fields,
// copied out of the caller's memory.
H3_Target :: struct {
	name:     string,
	port:     int,
	deadline: Deadline,
	roots:    []^x509.Certificate,
	tls:      Dial_TLS,
	storage:  []u8,
	fields:   []http3.Field,
	method:   string,
	path:     string,
	authority: string,
	protocol: string,
}

// The dial settings an exchange or tunnel needs: server name, port, deadline
// and roots (the pool's system roots when dial.tls.root_cas is nil). The
// system roots are loaded once, at the first dial that needs them; a load
// that fails, or finds no certificate, fails that dial with .Invalid_Config
// and the store's error as cause (docs/errors.md row 16), as the TCP dial
// fails through the TLS capsule, and the next dial tries the store again.
h3_target_init :: proc(
	target: ^H3_Target,
	p: ^H3_Pool,
	r: ^Runtime,
	dial: Dial_Config,
) -> (Error, TLS_Error) {
	if dial.deadline == {} { return General_Error.Invalid_Config, nil }
	if !deadline_valid(r, dial.deadline) { return General_Error.Invalid_Config, nil }
	if dial.port <= 0 { return General_Error.Invalid_Config, nil }
	if dial.port > 65535 { return General_Error.Invalid_Config, nil }
	if dial.host == "" { return General_Error.Invalid_Config, nil }

	settings := dial.tls.? or_else Dial_TLS{}
	name := settings.server_name if settings.server_name != "" else dial.host

	if len(name) > DIAL_HOST_MAX {
		// The TCP dial's bound (RFC 1035 section 2.3.4), so a name is
		// accepted or refused the same on every protocol.
		return General_Error.Invalid_Config, nil
	}

	target.tls = settings
	target.port = dial.port
	target.deadline = dial.deadline
	if settings.root_cas != nil {
		target.roots = settings.root_cas.roots[:settings.root_cas.count]
	} else {
		sync.lock(&p._mutex)
		defer h3_pool_unlock(p)
		if !p._have_system_roots {
			load := p._load_system_roots if p._load_system_roots != nil else cert_pool_load_system
			added, failure := load(&p._system_roots)

			if failure != nil || !added {
				// What a partial load added is dropped: the next dial
				// loads the store whole again.
				cert_pool_destroy(&p._system_roots)
				p._system_roots = {}
				if failure == nil {
					failure = TLS_General_Error.Invalid_Trust_Roots
				}

				return General_Error.Invalid_Config, failure
			}

			p._have_system_roots = true
		}

		target.roots = p._system_roots.roots[:p._system_roots.count]
	}

	// The name is copied with the fields (h3_target_fields).
	target.name = name

	return {}, nil
}

// Builds the request's field section with http.request_fields (plus
// accept-encoding when accept is set and the request has none) and copies
// the pseudo-fields, the name and every field into target.storage.
h3_target_fields :: proc(
	target: ^H3_Target,
	request: http.Request,
	content_length: i64,
	protocol: string,
	accept: string,
) -> http.Error {
	headers: [H3_REQUEST_FIELDS]http.Header
	scratch: [H3_REQUEST_NAMES]u8
	count, error := http.request_fields(
		request,
		scratch[:],
		headers[:H3_REQUEST_FIELDS - 1],
		content_length,
		protocol,
	)

	if error != nil {
		return error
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

	bytes := len(target.name)

	for header in headers[:count] {
		bytes += len(header.name) + len(header.value)
	}

	storage, storage_error := make([]u8, bytes, context.allocator)
	fields, fields_error := make([]http3.Field, count, context.allocator)

	if storage_error != nil || fields_error != nil {
		delete(storage)
		delete(fields)
		return .Out_Of_Memory
	}

	at := 0
	clone :: proc(storage: []u8, at: ^int, value: string) -> string {
		start := at^
		at^ += copy(storage[start:], value)
		return string(storage[start:at^])
	}

	target.name = clone(storage, &at, target.name)
	regular := 0

	for header in headers[:count] {
		name := clone(storage, &at, header.name)
		value := clone(storage, &at, header.value)

		switch name {
		case ":method":
			target.method = value
		case ":path":
			target.path = value
		case ":authority":
			target.authority = value
		case ":protocol":
			target.protocol = value
		case ":scheme":
			if value != "https" {
				delete(storage)
				delete(fields)
				return .Invalid_URL
			}
		case:
			fields[regular] = {
				name          = name,
				value         = value,
				never_indexed =
					name == "authorization" ||
					name == "proxy-authorization" ||
					name == "cookie",
			}

			regular += 1
		}
	}

	target.storage = storage
	target.fields = fields[:regular]

	return {}
}

// Fills the capsule request from target.
h3_target_request :: proc(target: ^H3_Target, request: ^http3.Client_Request) {
	request.method = target.method
	request.target = target.path
	request.authority = target.authority
	request.protocol = target.protocol
	request.headers = target.fields
	request.certificates = target.tls.certificates
	request.get_client_certificate = target.tls.get_client_certificate
	request.get_client_certificate_user = target.tls.get_client_certificate_user
	request.session_cache = target.tls.client_session_cache
}

h3_target_free :: proc(target: ^H3_Target, allocator: mem.Allocator) {
	delete(target.storage, allocator)
	delete(target.fields, allocator)
	target^ = {}
}

// The exchange's fields; the length the capsule announces (-1: none).
h3_exchange_fields :: proc(
	x: ^H3_Exchange,
	request: http.Request,
	content_length: i64,
) -> (i64, http.Error) {
	// A caller's accept-encoding is sent as given and turns decoding off for
	// the exchange; a Range request offers identity alone (h2_request_accept).
	caller_accept, ranged := http.request_coding_fields(request.headers)
	x._decode_off = caller_accept
	accept := h2_request_accept(ranged, h2_accept_encoding(x._pool._config.decode))

	if error := h3_target_fields(&x._target, request, content_length, "", accept); error != nil {
		return -1, error
	}

	for field in x._target.fields {
		if field.name == "content-length" {
			return content_length, {}
		}
	}

	return -1, {}
}

// A capsule error as the runtime's Error (docs/errors.md, section 6.6); the
// Client_Error itself is kept for h3_failure_cause.
h3_client_error :: proc(e: http3.Client_Error) -> Error {
	switch e {
	case .None:
		return {}
	case .Deadline:
		return .Deadline_Exceeded
	case .Invalid_Request:
		return General_Error.Invalid_Config
	case .Source:
		// The facade's own upload source or body sink misbehaved.
		return internal_fault()
	case .Cancelled:
		return .Host_Cancelled
	case .Capacity, .Body_Limit:
		return .Capacity
	case .Certificate, .Protocol:
		// A certificate or handshake failure, or invalid peer data.
		return protocol_failed()
	case .Request_Rejected, .Peer_Reset:
		// The peer reset the response stream (docs/errors.md row 11);
		// H3_REQUEST_REJECTED resets it before processing the request.
		return .Peer_Reset
	case .Network:
		// The lane's transport failed: a transport failure (docs/errors.md
		// row 20), never the row-21 contract fault HTTP/1.1 and HTTP/2 reserve
		// for a bridge or capsule fault. The capsule reports no core:net
		// cause, so the value is the one a lane meets: its UDP socket was
		// refused (ICMP unreachable, the server's CONNECTION_REFUSED) or
		// closed by an error (the peer's error close, a failed recv or
		// send). A socket that could not be opened, bound or configured is
		// reported the same way until the capsule returns its cause (D9).
		return net.UDP_Recv_Error.Connection_Refused
	case .Peer_Closed:
		// A clean close before the response (docs/errors.md row 12).
		return .EOF
	}

	return internal_fault()
}

// Whether the lane x's request went out on was lost under it before the
// server can have read the request (H3_Failure_Detail.lane_lost): the lane
// had served a request before, it ended without a word from its peer, no
// response octet arrived (an interim head included), and the peer
// acknowledged none of the request.
// Read under the pool's lock, before the lane is given back.
h3_exchange_lane_lost :: proc(x: ^H3_Exchange, c: ^http3.Client) -> bool {
	assert(x != nil)
	assert(c != nil)

	if !c.lost || c.request_acknowledged || x._head {
		return false
	}

	// An interim head (100, 103) is a response octet too: the server read
	// the request to answer it.
	if c.received_bytes > 0 || c.informational > 0 {
		return false
	}

	return c.requests > 1
}

h3_exchange_check :: proc(x: ^H3_Exchange) -> Error {
	if x == nil || x._self != x {
		return .Not_Initialized
	}

	if !is_current_task(x._task) {
		return .Wrong_Task
	}

	return {}
}

// Records the exchange's first failure.
h3_exchange_fail :: proc(
	x: ^H3_Exchange,
	error: Error,
	client: http3.Client_Error,
	peer_code: u64 = 0,
) {
	if x._error == nil {
		x._error = error
		x._failure.client = client
		x._failure.not_processed = !x._started && (client == .Request_Rejected || !x._on_wire)
		if error == .Peer_Reset {
			x._failure.peer_code = peer_code
			if peer_code == 0 && client == .Request_Rejected {
				// The capsule tells a rejection by the reset's code.
				x._failure.peer_code = u64(http3.Error_Code.H3_Request_Rejected)
			}
		}
	}

	if x._resolving {
		resolve_destroy(&x._resolve)
		x._resolving = false
	}

	x._state = .Done
}

// Gives the lane back (cancelling a running request) and closes the watch.
h3_exchange_release :: proc(x: ^H3_Exchange) {
	if x._begun {
		p := x._pool
		sync.lock(&p._mutex)
		http3.pool_exchange_end(&x._px)
		h3_keeper_arm(p, x._runtime)
		h3_pool_unlock(p)
		x._begun = false
	}

	h3_watch_close(&x._watch, &x._watched)
	if x._resolving {
		resolve_destroy(&x._resolve)
		x._resolving = false
	}
}

h3_exchange_free :: proc(x: ^H3_Exchange) {
	allocator := x._allocator

	if x._resolving {
		resolve_destroy(&x._resolve)
	}

	if x._decoding {
		body_decoder_destroy(&x._decoder)
	}

	h3_target_free(&x._target, allocator)
	delete(x._out, allocator)
	delete(x._in, allocator)
	delete(x._request_trailers, allocator)
	delete(x._trailer_names, allocator)
	delete(x._response.headers, allocator)
	delete(x._header_storage, allocator)
	delete(x._trailers, allocator)
	delete(x._trailer_storage, allocator)
	if x._pool != nil {
		sync.atomic_sub(&x._pool._users, 1)
	}

	x^ = {}
}

// Moves the exchange's deadline to deadline: its lane's request bound, and
// the bound of a lane it has yet to begin. The Client gives an attempt that
// kept part of its deadline for TCP the rest once it can no longer fall back
// (client_h3_extend).
h3_exchange_deadline :: proc(x: ^H3_Exchange, deadline: Deadline) {
	if h3_exchange_check(x) != nil {
		return
	}

	x._target.deadline = deadline

	if !x._begun {
		return
	}

	p := x._pool
	sync.lock(&p._mutex)
	http3.pool_exchange_deadline(&x._px, deadline_to_time(x._runtime, deadline))
	h3_pool_unlock(p)
}

// Copies the response head out of the lane, and sets up decoding.
h3_exchange_on_head :: proc(x: ^H3_Exchange, c: ^http3.Client, status: int) {
	headers, storage, ok := h3_lane_fields(c, http3.client_response_field, x._allocator)

	if !ok {
		h3_exchange_fail(x, mem.Allocator_Error.Out_Of_Memory, .None)
		return
	}

	x._head = true
	if x._head_bound {
		// The lane's deadline bounded the request until its head; from here
		// the exchange has none (H3_Exchange._head_bound).
		http3.pool_exchange_deadline(&x._px, H3_NO_DEADLINE)
	}

	x._header_storage = storage
	x._response = {
		status         = status,
		headers        = headers,
		content_length = -1,
	}

	for header in headers {
		if header.name == "content-length" {
			if value, valid := strconv.parse_i64_of_base(header.value, 10); valid && value >= 0 {
				x._response.content_length = value
			}
		}
	}

	method := "HEAD" if x._method == .HEAD else ""
	decode := x._pool._config.decode
	// A 206 carries a range of the coded representation, which cannot be
	// decoded on its own (RFC 9110 section 15.3.7): it passes through.
	if decode == {} { return }
	if x._decode_off { return }
	if status == 206 { return }
	if !http.response_body_allowed(status, method) { return }
	if !h2_one_content_encoding(headers) { return }

	for header in headers {
		if header.name != "content-encoding" {
			continue
		}

		coding, known := http.content_encoding_parse(header.value)

		if !known || coding == .Identity || coding not_in decode {
			break
		}

		config := Body_Decoder_Config {
			coding            = coding,
			max_encoded_bytes = x._pool._config.max_response_body_bytes,
			max_decoded_bytes = x._pool._config.max_decoded_bytes,
			// A response may declare any window RFC 7932 defines. Its memory
			// is the client's, bounded by its own request limits, and never
			// counts against a server's, even when a handler drives it.
			brotli_window     = BODY_DECODER_MAX_BROTLI_WINDOW,
			uncounted         = true,
			allocator         = x._allocator,
		}

		if error := body_decoder_init(&x._decoder, config); error != nil {
			h3_exchange_fail(x, error, .None)
			return
		}

		x._decoding = true
		x._response.coding = coding
		x._response.content_length = -1
		break
	}
}

h3_exchange_on_trailers :: proc(x: ^H3_Exchange, c: ^http3.Client) {
	if _, have := http3.client_trailer_field(c, 0); !have {
		return
	}

	trailers, storage, ok := h3_lane_fields(c, http3.client_trailer_field, x._allocator)

	if !ok {
		h3_exchange_fail(x, mem.Allocator_Error.Out_Of_Memory, .None)
		return
	}

	x._trailers, x._trailer_storage = trailers, storage
}

// A copy of a lane's response fields or trailers in one block.
h3_lane_fields :: proc(
	c: ^http3.Client,
	field: proc(c: ^http3.Client, index: int) -> (http3.Field, bool),
	allocator: mem.Allocator,
) -> (
	[]http.Header,
	[]u8,
	bool,
) {
	count, bytes := 0, 0

	for {
		f, have := field(c, count)

		if !have {
			break
		}

		count += 1
		bytes += len(f.name) + len(f.value)
	}

	headers, headers_error := make([]http.Header, count, allocator)
	storage, storage_error := make([]u8, bytes, allocator)

	if headers_error != nil || storage_error != nil {
		delete(headers, allocator)
		delete(storage, allocator)
		return nil, nil, false
	}

	at := 0

	for i in 0 ..< count {
		f, _ := field(c, i)
		name_at := at
		at += copy(storage[at:], f.name)
		value_at := at
		at += copy(storage[at:], f.value)
		headers[i] = { string(storage[name_at:value_at]), string(storage[value_at:at]) }
	}

	return headers, storage, true
}

// Decodes buffered response bytes into buffer.
h3_exchange_decode :: proc(x: ^H3_Exchange, buffer: []u8) -> (int, Error) {
	read := 0

	for read < len(buffer) && !x._decode_done {
		input := x._in[x._in_at:x._in_n]

		if len(input) == 0 && !x._in_end {
			break
		}

		if len(input) == 0 && !x._coded_seen {
			// Content-Encoding on an empty body: empty, as Go reads it.
			x._decode_done = true
			break
		}

		x._coded_seen = true
		r := body_decoder_step(&x._decoder, input, buffer[read:], x._in_end)

		if r.err != .None {
			x._failure.decode = r.err
			x._failure.http = .Content_Decoding_Failed
			h3_exchange_release(x)
			h3_exchange_fail(x, decode_failure(r.err), .None)
			return 0, x._error
		}

		x._in_at += r.consumed
		read += r.produced
		if r.status == .Done {
			x._decode_done = true
		} else if r.consumed == 0 && r.produced == 0 {
			break
		}
	}

	if x._decode_done && x._in_at < x._in_n {
		// Bytes after the end of the coded body.
		x._failure.http = .Content_Decoding_Failed
		x._failure.decode = .Trailing_Data
		h3_exchange_release(x)
		h3_exchange_fail(x, protocol_failed(), .None)
		return 0, x._error
	}

	if read > 0 {
		return read, {}
	}

	if x._decode_done && x._in_end {
		return 0, .EOF
	}

	if len(buffer) == 0 {
		return 0, {}
	}

	return 0, .Pending
}

// Upload_Source.next: the buffered body, then End once finished.
h3_upload_next :: proc(data: rawptr, dst: []u8) -> (int, http3.Upload_Status) {
	x := cast(^H3_Exchange)data
	n := copy(dst, x._out[:x._out_n])

	if n > 0 {
		copy(x._out, x._out[n:x._out_n])
		x._out_n -= n
		return n, .Data
	}

	if x._finished {
		return 0, .End
	}

	return 0, .Pending
}

h3_upload_trailers :: proc(data: rawptr) -> []http3.Field {
	x := cast(^H3_Exchange)data

	return x._request_trailers
}

// Body_Sink.write: response bytes into the buffer, Pending while it is full.
h3_sink_write :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, http3.Body_Status) {
	x := cast(^H3_Exchange)data

	if final {
		x._in_end = true
		return 0, .Ready
	}

	if x._in_at > 0 {
		copy(x._in, x._in[x._in_at:x._in_n])
		x._in_n -= x._in_at
		x._in_at = 0
	}

	room := len(x._in) - x._in_n

	if len(chunk) == 0 {
		return 0, .Ready if room > 0 else .Pending
	}

	n := copy(x._in[x._in_n:], chunk)
	x._in_n += n
	if n > 0 {
		idle_clock_stop(&x._idle)
	}

	if n < len(chunk) {
		return n, .Pending
	}

	return n, .Ready
}

// Dups the lane's socket for task to wait on.
h3_watch_open :: proc(
	watch: ^Datagram_Socket,
	watched: ^bool,
	task: ^Task,
	c: ^http3.Client,
) -> Error {
	socket, ok := http3.client_socket(c)

	if !ok {
		return .Handle_Closed
	}

	dup, duplicated := h3_duplicate(socket)

	if duplicated != nil {
		return duplicated
	}

	adopted, error := adopt_udp(task.runtime, task, dup)

	if error != nil {
		return error_from_runtime(error)
	}

	watch^ = adopted
	watched^ = true

	return {}
}

h3_watch_close :: proc(watch: ^Datagram_Socket, watched: ^bool) {
	if watched^ {
		_ = close(watch^)
		watch^ = {}
		watched^ = false
	}
}

// Waits on the lane's socket (and for write while it holds a datagram) until
// its next timer or extra, whichever is earlier.
h3_wait :: proc(
	r: ^Runtime,
	watch: Datagram_Socket,
	watched: bool,
	wait: time.Duration,
	armed, write: bool,
	extra: Deadline,
) -> (Resume_Result, Error) {
	deadline := extra

	if armed {
		timer := deadline_after(r, wait)

		if deadline == {} || timer.at < deadline.at {
			deadline = timer
		}
	}

	if !watched {
		if deadline != {} {
			// Never later than a timer the task armed already.
			if sleep_until_earlier(r, deadline) == .Pending {
				return .Waiting, {}
			}
		}

		return .Yield, {}
	}

	error := wait_datagram(watch, true, write, deadline)

	switch error {
	case .Pending:
		return .Waiting, {}
	case nil, .Deadline_Exceeded:
		// Readable, or the lane's timer is due: step it.
		return .Yield, {}
	}

	// The socket cannot be waited on: the caller fails its exchange or tunnel.
	return .Done, error_from_runtime(error)
}

// The open tunnel's readiness, under the pool's lock.
h3_client_tunnel_readiness :: proc(t: ^H3_Client_Tunnel) -> H3_Readiness {
	stream := http3.client_connect_stream(t._connect)
	readable, writable, remote_fin, cancelled := http3.connect_stream_status(stream)

	if t._finished {
		writable = 0
	}

	return { readable, writable, remote_fin, cancelled, false }
}

// The server's answer, copied out of the tunnel. False, with nothing recorded,
// when the copy cannot be allocated.
h3_tunnel_head :: proc(t: ^H3_Client_Tunnel) -> bool {
	status, fields := http3.client_connect_headers(t._connect)
	bytes := 0

	for f in fields {
		bytes += len(f.name) + len(f.value)
	}

	headers, headers_error := make([]http.Header, len(fields), t._allocator)
	storage, storage_error := make([]u8, bytes, t._allocator)

	if headers_error != nil || storage_error != nil {
		delete(headers, t._allocator)
		delete(storage, t._allocator)
		return false
	}

	at := 0

	for f, i in fields {
		name_at := at
		at += copy(storage[at:], f.name)
		value_at := at
		at += copy(storage[at:], f.value)
		headers[i] = { string(storage[name_at:value_at]), string(storage[value_at:at]) }
	}

	t._status = status
	t._headers, t._header_storage = headers, storage

	return true
}

// The open tunnel's stream, on its task.
h3_client_tunnel_stream :: proc(t: ^H3_Client_Tunnel) -> (^http3.Connect_Stream, Error) {
	if t == nil {
		return nil, .Not_Initialized
	}

	if t._self != t || t._state == .Done {
		if t._error != nil {
			return nil, t._error
		}

		return nil, .Handle_Closed
	}

	if !is_current_task(t._task) {
		return nil, .Wrong_Task
	}

	if t._state != .Running || t._connect == nil || t._connect.opening || !t._connect.ready {
		return nil, .Pending
	}

	return http3.client_connect_stream(t._connect), {}
}

h3_client_tunnel_error :: proc(t: ^H3_Client_Tunnel, status: http3.Connect_IO_Status) -> Error {
	switch status {
	case .None:
		return {}
	case .Pending:
		return .Pending
	case .End:
		if t._finished {
			// Writing after h3_tunnel_finish.
			return .Wrong_Phase
		}

		return .EOF
	case .Cancelled:
		if t._reset_sent {
			return .Handle_Closed
		}

		return .Peer_Reset
	case .Failed:
	}

	// The capsule's stream failed under the tunnel (its connection).
	return internal_fault(.Invalid_Connection)
}

// Closes the tunnel: a tunnel that finished both ways leaves its lane
// quietly, any other is reset; the step runs once more; everything is freed.
// Later calls see error (.Handle_Closed for a clean end), and t keeps only that.
h3_tunnel_close :: proc(t: ^H3_Client_Tunnel, error: Error, client: http3.Client_Error) {
	p := t._pool

	if t._connect != nil && t._state == .Running {
		sync.lock(&p._mutex)
		if t._connect.owner != nil {
			stream := http3.client_connect_stream(t._connect)

			if stream.fin_sent && stream.remote_fin {
				http3.client_connect_detach(t._connect)
			} else {
				http3.client_connect_abort(t._connect)
			}

		} else {
			http3.client_connect_release(t._connect)
		}

		h3_keeper_arm(p, t._runtime)
		h3_pool_unlock(p)
	}

	final := error

	if final == nil {
		final = .Handle_Closed
	}

	t._state = .Done
	t._error = final
	t._failure.client = client
	t._failure.not_processed = client == .Request_Rejected
	if t._step != nil && !t._step_done {
		t._step_done = true
		_ = t._step(t, t._step_user)
	}

	failure, status := t._failure, t._status
	h3_tunnel_free(t)
	t._error = final
	t._failure = failure
	t._status = status
}

h3_tunnel_free :: proc(t: ^H3_Client_Tunnel) {
	allocator := t._allocator
	h3_watch_close(&t._watch, &t._watched)
	if t._resolving {
		resolve_destroy(&t._resolve)
	}

	if t._connect != nil {
		free(t._connect, allocator)
	}

	h3_target_free(&t._target, allocator)
	delete(t._headers, allocator)
	delete(t._header_storage, allocator)
	if t._pool != nil {
		sync.atomic_sub(&t._pool._users, 1)
	}

	t^ = {}
}

// The pool's configuration with its defaults filled; false when a limit is
// out of range.
h3_pool_config_resolve :: proc(config: H3_Pool_Config) -> (H3_Pool_Config, bool) {
	result := config

	if result.max_response_body_bytes == 0 {
		result.max_response_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	}

	if result.max_decoded_bytes == 0 {
		result.max_decoded_bytes = result.max_response_body_bytes
	}

	if result.max_informational == 0 {
		result.max_informational = H3_DEFAULT_INFORMATIONAL
	}

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	idle, idle_valid := client_body_idle_resolve(result.body_idle_timeout)
	result.body_idle_timeout = idle
	valid :=
		idle_valid &&
		result.max_lanes >= 0 &&
		result.max_lanes <= http3.POOL_CAP &&
		http3.receive_buffer_valid(result.receive_buffer_bytes) &&
		result.max_response_body_bytes > 0 &&
		result.max_response_body_bytes <= http.MAX_BODY_SIZE &&
		result.max_decoded_bytes > 0 &&
		result.max_decoded_bytes <= http.MAX_BODY_SIZE &&
		result.max_head_bytes >= 0 &&
		result.max_head_bytes <= http3.CLIENT_HEAD_BYTES &&
		result.max_informational > 0

	return result, valid
}
