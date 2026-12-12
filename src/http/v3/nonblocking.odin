package http3

// The pool without waiting (Pool_Config.nonblocking): an exchange or a tunnel
// is begun, then stepped by its owner whenever the lane's socket or its next
// timer is due, and nothing here ever blocks. The owner waits on the lane's
// socket (client_socket) for read, and for write while client_next_wait says
// a datagram is held, with client_next_wait's timer.
//
// The blocking forms (pool_exchange_request, pool_connect_open) run the same
// steps in a loop; a non-blocking pool refuses them.

import "core:crypto/x509"
import async "shared:async/runtime"
import "core:net"
import "core:time"

// Pump turns client_pump_once takes before it reports more to do.
CLIENT_PUMP_TURNS :: 32
// How long client_pump_once turns before it reports more to do, whatever
// turns are left. Its owner checks its clocks between calls (the facade's
// body idle bound), and a check charges at most a tick (http.RATE_TICK) as
// time the owner may not have run: a flood of junk took the 32 turns 1.6 s
// under the address sanitizer, so each second and a half of silence counted
// as one, and the bound fired three times late.
CLIENT_PUMP_SPAN :: 100 * time.Millisecond
// Datagrams a non-blocking lane takes in on one turn before it drives again,
// and so acknowledges them: half the transport's received-packet window
// (quic.K_RECV_WINDOW), which one ACK range must cover.
CLIENT_DRAIN_DATAGRAMS :: 32
// What client_next_wait reports at most: before adoption, the handshake's
// timers run on the old 40 ms receive timeout; after it, every timer the
// transport does not arm (idle, drains) is looked at once a second.
CLIENT_HANDSHAKE_WAIT :: 40 * time.Millisecond
CLIENT_MAX_WAIT :: time.Second

EXCHANGE_HANDSHAKE :: 1
EXCHANGE_REQUEST :: 2
EXCHANGE_DONE :: 3

// One request on a non-blocking pool, from pool_exchange_begin to
// pool_exchange_end. The request (and what it points to: fields, upload
// source, body sink) is borrowed until pool_exchange_end. The lane is held
// for the exchange until pool_exchange_end, by the holder given to
// pool_exchange_begin or else by the exchange itself (its address), so an
// exchange must not move in memory between begin and end.
Pool_Exchange :: struct {
	slot:    ^Pool_Slot,
	client:  ^Client,
	request: Client_Request,
	holder:  rawptr,
	phase:   u8,
}

// Pumps the lane until its socket is empty, CLIENT_PUMP_TURNS turns ran or
// CLIENT_PUMP_SPAN passed.
// alive: the lane lives. idle: the socket was found empty and no request body
// moved on the last turn, so wait (client_next_wait) before the next call;
// otherwise call again soon.
client_pump_once :: proc(c: ^Client) -> (alive, idle: bool) {
	if c == nil || c.dead {
		return false, true
	}

	taken := c.upload_read
	began := async.clock_tick()

	for turn in 0 ..< CLIENT_PUMP_TURNS {
		if turn > 0 && time.tick_diff(began, async.clock_tick()) >= CLIENT_PUMP_SPAN {
			break
		}

		upload, at, n, fin := c.upload_read, c.request_at, c.request_n, c.request_fin
		_ = client_pump(c)

		if c.dead {
			return false, true
		}

		if !c.recv_idle {
			continue
		}

		if c.request_queued &&
		   (
		       upload != c.upload_read ||
		           at != c.request_at ||
		           n != c.request_n ||
		           fin != c.request_fin
		   ) {
			continue
		}

		// A pushed body that ran dry on this call is refilled by the owner,
		// which runs only after this returns: report more to do rather than
		// wait on a socket that may stay silent.
		return true, !client_upload_drained(c, taken)
	}

	return true, false
}

// The pushed request body moved since taken and its source has nothing more
// yet: the owner may have more to give it.
client_upload_drained :: proc(c: ^Client, taken: i64) -> bool {
	upload := c.request.upload

	return c.request_queued &&
		upload != nil &&
		upload.next != nil &&
		!c.upload_ended &&
		c.upload_read != taken
}

// The lane's socket, to wait on; borrowed (the lane closes it).
client_socket :: proc(c: ^Client) -> (socket: net.UDP_Socket, ok: bool) {
	if c == nil || c.dead || !c.have_socket {
		return {}, false
	}

	return c.socket, true
}

// How long the lane may sleep before it must be pumped again, whether a timer
// is armed at all, and whether it holds a datagram the socket refused (wait
// for write as well). At most CLIENT_HANDSHAKE_WAIT before adoption and
// CLIENT_MAX_WAIT after.
// A caller's wall-clock deadline as a monotonic tick, taken once where it
// enters the pool: a later wall-clock step does not move it. Zero stays zero,
// which compares as long past, as a zero time.Time did.
deadline_tick :: proc(deadline: time.Time) -> time.Tick {
	if deadline == {} {
		return {}
	}

	left := i128(time.diff(async.clock_wall(), deadline))
	at := clamp(i128(async.clock_tick()._nsec) + left, 1, i128(max(i64)))

	return time.Tick{ _nsec = i64(at) }
}

// Whether a deadline tick has passed (a zero tick has).
tick_passed :: proc(deadline: time.Tick) -> bool {
	return time.tick_diff(async.clock_tick(), deadline) <= 0
}

client_next_wait :: proc(c: ^Client) -> (wait: time.Duration, armed, write: bool) {
	if c == nil || c.dead || !c.have_socket {
		return 0, false, false
	}

	write = c.pending_output.n > 0 && c.pending_output.retry_at == 0
	held := c.pending_output.n > 0

	if !c.adopted {
		return CLIENT_HANDSHAKE_WAIT, true, write
	}

	now := transport_now_us()
	earliest := now + i64(CLIENT_MAX_WAIT / time.Microsecond)

	// A held datagram keeps the transport's idle, loss and PTO timers, and its
	// retry timer when the kernel was short of buffers (pending_due_us).
	if !held {
		if at, timer_armed := transport_timer_us(&c.transport); timer_armed && at < earliest {
			earliest = at
		}

	} else if at, due := pending_due_us(&c.transport, &c.pending_output); due && at < earliest {
		earliest = at
	}

	if c.request_queued && !c.response_ready && c.deadline != (time.Tick{}) {
		left := duration_us(time.tick_diff(async.clock_tick(), c.deadline))
		earliest = min(earliest, now + max(left, 0))
	}

	return time.Duration(max(earliest - now, 0)) * time.Microsecond, true, write
}

// Closes a lane whose handshake did not complete, for good: nothing drives it
// on with what its last request lent it. It tells its server with
// CONNECTION_CLOSE and APPLICATION_ERROR, which RFC 9000 section 10.2.3 has a
// client send before its handshake completes: in 0-RTT for a lane that sent
// a request there, so the server drops the request; in an Initial or
// Handshake packet otherwise, so the server frees the half-open connection
// instead of waiting out its handshake deadline.
client_abandon_handshake :: proc(c: ^Client) {
	assert(!c.adopted)

	if c.early_started && c.have_socket && !c.dead {
		client_close_transport(c, CLIENT_APPLICATION_ERROR, "abandoned")
		_ = udp_flush(c.socket, &c.pending_output)
	} else if !c.dead {
		client_send_close(c, CLIENT_APPLICATION_ERROR, 0)
	}

	client_close(c)
	_ = client_fail(c, .Cancelled, "handshake abandoned")
}

// The transport code a client closes with before its handshake completed:
// APPLICATION_ERROR (RFC 9000 section 20.1).
CLIENT_APPLICATION_ERROR :: 0x0c

// A lane gives the request's session cache back when its exchange or tunnel
// ends: tickets the server sends later go to the pool's own cache, which
// lives as long as the lane.
client_session_cache_return :: proc(c: ^Client) {
	c.session_cache = c.pool_sessions
}

// How long the owner of a non-blocking pool may wait before pool_maintain
// must serve the lanes no exchange holds again: their earliest timer
// (client_next_wait, so at most CLIENT_MAX_WAIT while one is open), or now
// for a lane whose handshake was abandoned (pool_maintain closes it). armed
// is false when no such lane is open: nothing needs serving until the next
// exchange. Datagrams an idle lane receives meanwhile are taken in at that
// pass.
pool_next_wait :: proc(pool: ^Pool) -> (wait: time.Duration, armed: bool) {
	if pool == nil {
		return 0, false
	}

	for slot in pool.slots {
		c := slot.client

		if c == nil || c.dead || slot.holds > 0 {
			continue
		}

		if !c.adopted {
			wait, armed = 0, true
			continue
		}

		if lane, lane_armed, _ := client_next_wait(c); lane_armed && (!armed || lane < wait) {
			wait, armed = lane, true
		}
	}

	return
}

// The final response status of the lane's request, once its head arrived.
client_response_status :: proc(c: ^Client) -> (status: int, ready: bool) {
	if c == nil || !c.have_status {
		return 0, false
	}

	return c.status, true
}

// The index-th regular field of the response head, borrowed from the lane
// until its next request.
client_response_field :: proc(c: ^Client, index: int) -> (Field, bool) {
	if c == nil || index < 0 || index >= c.header_count {
		return {}, false
	}

	h := c.header_offsets[index]

	return {
			name = string(c.header_storage[h.name:h.name + h.length_name]),
			value = string(c.header_storage[h.value:h.value + h.length_value]),
		},
		true
}

// The index-th response trailer field, borrowed like client_response_field.
client_trailer_field :: proc(c: ^Client, index: int) -> (Field, bool) {
	if c == nil || index < 0 || index >= c.trailer_count {
		return {}, false
	}

	h := c.trailer_offsets[index]

	return {
			name = string(c.trailer_storage[h.name:h.name + h.length_name]),
			value = string(c.trailer_storage[h.value:h.value + h.length_value]),
		},
		true
}

// Records fallback as the lane's error when it failed without one, and
// returns the error it now holds. The first failure stays: every later step
// of the exchange reports it again (EXCHANGE_DONE returns c.err), so a lane
// that died in silence is not read as a completed response on the next call.
client_record_failure :: proc(c: ^Client, fallback: Client_Error) -> Client_Error {
	if c.err == .None {
		c.err = fallback
	}

	return c.err
}

// Records failure as the tunnel's error, unless it already holds one, and
// returns the error it now holds. Called before the tunnel leaves its lane:
// client_connect_poll on a tunnel without a lane reports t.error, so every
// later poll repeats the first failure instead of turning it into Cancelled.
client_connect_record_failure :: proc(t: ^Client_Connect, failure: Client_Error) -> Client_Error {
	if t.error == .None {
		t.error = failure
	}

	return t.error
}

// Begins request on a non-blocking pool: admits it to a lane (reusing one,
// or opening a connection to address), sends what can be sent now and
// returns. With reuse_only, a request no live lane takes is .Capacity with
// nothing sent and no connection opened (address is then never used). The
// lane is held for this exchange until pool_exchange_end: by holder when
// given (a holder's other exchanges may then take the lane once this one
// ends), otherwise by the exchange itself. A held lane is never freed or
// recycled, so an exchange that is never ended keeps its lane.
// On an error x holds nothing.
pool_exchange_begin :: proc(
	pool: ^Pool,
	x: ^Pool_Exchange,
	address: net.Endpoint,
	name: string,
	request: Client_Request,
	roots: []^x509.Certificate,
	deadline: time.Time,
	reuse_only: bool,
	holder: rawptr,
) -> Client_Error {
	if x == nil {
		return .Invalid_Request
	}

	x^ = {}
	if pool == nil { return .Invalid_Request }
	if !pool.config.nonblocking { return .Invalid_Request }
	if !client_request_valid(request) { return .Invalid_Request }
	if !idle_config_valid(pool.config.idle) { return .Invalid_Request }
	if pool.config.max_lanes < 0 { return .Invalid_Request }
	if pool.config.max_lanes > POOL_CAP { return .Invalid_Request }

	if request.cancel != nil && request.cancel(request.cancel_data) {
		return .Cancelled
	}

	if len(name) == 0 || len(name) > 256 || address.port <= 0 {
		return .Protocol
	}

	until := deadline_tick(deadline)

	if tick_passed(until) {
		return .Deadline
	}

	owner := holder if holder != nil else rawptr(x)
	x.request = request
	x.holder = owner
	slot, reuse, admit_error := pool_admit(
		pool,
		address,
		name,
		request,
		roots,
		deadline,
		false,
		reuse_only,
		owner,
	)

	if admit_error != .None {
		x^ = {}
		return admit_error
	}

	x.slot = slot
	x.client = slot.client
	context.allocator = pool_allocator(pool)
	c := slot.client

	if !reuse {
		initial := request
		initial.receive_buffer_bytes = pool.config.receive_buffer_bytes
		initial.session_cache = request.session_cache
		if initial.session_cache == nil {
			initial.session_cache = &pool.sessions
		}

		if !client_start_open(c, address, name, roots, deadline, &initial, pool.config.idle, true) {
			error := client_record_failure(c, .Network)
			pool_exchange_end(x)
			return error
		}

		c.pool_sessions = &pool.sessions

		x.phase = EXCHANGE_HANDSHAKE
		return .None
	}

	c.deadline = until
	c.roots = roots
	if !client_request_open_tick(c, request, until) {
		error := client_record_failure(c, .Protocol)
		pool_exchange_end(x)
		return error
	}

	x.phase = EXCHANGE_REQUEST

	return .None
}

// Moves the exchange's deadline: the lane's request bound from now on. A
// caller that bounded the request until its head lifts the bound once the
// head arrived.
pool_exchange_deadline :: proc(x: ^Pool_Exchange, deadline: time.Time) {
	if x == nil || x.client == nil {
		return
	}

	x.client.deadline = deadline_tick(deadline)
}

// Moves the exchange on without waiting: done once the response is complete
// (error .None) or the exchange failed; idle when the lane's socket is empty
// (wait before the next step, see client_next_wait).
pool_exchange_step :: proc(x: ^Pool_Exchange) -> (done, idle: bool, error: Client_Error) {
	if x == nil || x.client == nil {
		return true, true, .Invalid_Request
	}

	c := x.client

	if x.phase == EXCHANGE_DONE {
		return true, true, c.err
	}

	if x.phase == EXCHANGE_HANDSHAKE {
		alive, quiet := client_pump_once(c)

		if !alive {
			x.phase = EXCHANGE_DONE
			return true, true, client_record_failure(c, .Network)
		}

		if !c.authed {
			return false, quiet, .None
		}

		if !client_request_open_tick(c, x.request, c.deadline) {
			x.phase = EXCHANGE_DONE
			return true, true, client_record_failure(c, .Protocol)
		}

		x.phase = EXCHANGE_REQUEST
	}

	alive, quiet := client_pump_once(c)

	if c.response_ready {
		x.phase = EXCHANGE_DONE
		return true, true, c.err
	}

	if !alive {
		x.phase = EXCHANGE_DONE
		return true, true, client_record_failure(c, .Network)
	}

	return false, quiet, .None
}

// Ends the exchange: a request still running is cancelled (its stream reset),
// the lane is released for the next request and the credential pin given
// back. x is zero after it.
pool_exchange_end :: proc(x: ^Pool_Exchange) {
	if x == nil {
		return
	}

	c := x.client

	if c != nil && !c.dead && !c.adopted {
		// The lane's handshake borrowed the request's roots, certificates
		// and session cache, which its owner may free once the exchange
		// ended: the lane closes with it.
		client_abandon_handshake(c)
	}

	if c != nil && !c.dead {
		if c.request_queued && !c.response_ready && (c.adopted || c.early_started) {
			if stream := client_stream(c, c.want_id); stream != nil {
				client_exchange_error(c, stream, .Cancelled, "cancelled", .H3_Request_Cancelled)
				client_drive(c)
			}
		}

		client_request_abandon(c)
	}

	if c != nil {
		c.request_queued = false
		c.request = {}
		client_session_cache_return(c)
	}

	if slot := x.slot; slot != nil && x.holder != nil && slot.holder == x.holder && slot.holds > 0 {
		slot.holds -= 1
		if slot.holds == 0 {
			slot.holder = nil
		}
	}

	x^ = {}
}

// Begins an extended CONNECT (RFC 9220) on a non-blocking pool, as
// pool_connect_open does but without waiting: tunnel is registered on its
// lane at once and client_connect_poll moves it on. reuse_only and holder as
// in pool_exchange_begin; the tunnel holds its lane until it leaves it
// (client_connect_detach, client_connect_abort, or the lane's end). request
// is borrowed until client_connect_poll reports the tunnel ready.
pool_connect_begin :: proc(
	pool: ^Pool,
	address: net.Endpoint,
	name: string,
	request: Client_Request,
	roots: []^x509.Certificate,
	deadline: time.Time,
	tunnel: ^Client_Connect,
	reuse_only: bool,
	holder: rawptr,
) -> Client_Error {
	if pool == nil || !pool.config.nonblocking || tunnel == nil || tunnel.owner != nil {
		return .Invalid_Request
	}

	fields: [64]Field
	if _, checked := pool_connect_check(address, name, request, deadline, fields[:]);
	   checked != .None {
		return checked
	}

	slot, reuse, admit_error := pool_admit(
		pool,
		address,
		name,
		request,
		roots,
		deadline,
		true,
		reuse_only,
		holder,
	)

	if admit_error != .None {
		return admit_error
	}

	context.allocator = pool_allocator(pool)
	c := slot.client
	tunnel^ = {
		owner   = c,
		opening = true,
		request = request,
		slot    = slot,
		holder  = holder,
		// No stream yet: an id no stream has, past any GOAWAY boundary.
		stream  = { id = max(u64) },
	}

	if !reuse {
		open_request := Client_Request {
			qpack                = request.qpack,
			ecn                  = request.ecn,
			cancel               = request.cancel,
			cancel_data          = request.cancel_data,
			certificates                = request.certificates,
			get_client_certificate      = request.get_client_certificate,
			get_client_certificate_user = request.get_client_certificate_user,
			session_cache               = request.session_cache,
			receive_buffer_bytes        = pool.config.receive_buffer_bytes,
		}

		if open_request.session_cache == nil {
			open_request.session_cache = &pool.sessions
		}

		if !client_start_open(
			c,
			address,
			name,
			roots,
			deadline,
			&open_request,
			pool.config.idle,
			true,
		) {
			error := client_record_failure(c, .Network)
			client_connect_release(tunnel)
			tunnel^ = {}
			return error
		}

		c.pool_sessions = &pool.sessions
	} else if !c.request_queued {
		// An exchange in flight on the lane keeps its own deadline.
		c.deadline = deadline_tick(deadline)
	}

	entry := -1

	for t, i in c.tunnels {
		if t == nil {
			entry = i
			break
		}
	}

	if entry < 0 {
		client_connect_release(tunnel)
		tunnel^ = {}
		return .Capacity
	}

	c.tunnels[entry] = tunnel

	return .None
}

// Moves a tunnel of pool_connect_begin on without waiting. ready: the server
// answered (client_connect_headers); with an error other than .None the
// tunnel was refused or failed and has left its lane. Once ready and open it
// pumps the lane, so the tunnel's data moves (connect_read, connect_write).
// idle as in pool_exchange_step.
client_connect_poll :: proc(
	t: ^Client_Connect,
	deadline: time.Time,
) -> (ready, idle: bool, error: Client_Error) {
	if t == nil {
		return false, true, .Invalid_Request
	}

	if t.owner == nil {
		return client_connect_left(t)
	}

	c := t.owner

	if tick_passed(deadline_tick(deadline)) && (t.opening || !t.ready) {
		failure := client_connect_record_failure(t, .Deadline)
		client_connect_abort(t)
		return false, true, failure
	}

	if t.opening {
		if c.authed && !c.request_queued {
			c.deadline = time.tick_add(async.clock_tick(), time.Second)
		}

		alive, quiet := client_pump_once(c)

		if !alive || t.owner == nil {
			failure := client_connect_record_failure(t, client_record_failure(c, .Network))
			client_connect_abort(t)
			return false, true, failure
		}

		if t.ready && t.error != .None {
			// Turned away (GOAWAY) before its stream opened.
			failure := t.error
			client_connect_abort(t)
			return true, true, failure
		}

		if !c.adopted || !client_connect_settings(c) {
			return false, quiet, .None
		}

		fields: [64]Field
		count, checked := pool_connect_check({ port = 1 }, "-", t.request, deadline, fields[:])

		if checked == .None {
			checked = client_connect_start(c, t, fields[:count])
		}

		t.request = {}
		if checked != .None {
			failure := client_connect_record_failure(t, checked)
			client_connect_abort(t)
			return false, true, failure
		}

		return false, false, .None
	}

	client_connect_lane_timer(c)
	alive, quiet := client_pump_once(c)

	// The lane died under the tunnel: client_fail detached it with the
	// lane's error, or, if it was not detached, it leaves now with that
	// error, as client_connect_step reports c.err.
	if t.owner == nil {
		return client_connect_left(t)
	}

	if !alive {
		failure := client_connect_record_failure(t, client_record_failure(c, .Network))
		client_connect_abort(t)
		return t.ready, true, failure
	}

	if !t.ready {
		failure := Client_Error.None

		if t.error != .None && t.stream.cancelled {
			failure = t.error
		} else if t.stream.cancelled {
			failure = .Cancelled
		} else if t.stream.failed {
			failure = .Protocol
		}

		if failure != .None {
			failure = client_connect_record_failure(t, failure)
			client_connect_abort(t)
			return false, true, failure
		}

		if !t.ready {
			return false, quiet, .None
		}
	}

	if t.error != .None {
		failure := t.error
		client_connect_abort(t)
		return true, true, failure
	}

	return true, quiet, .None
}

// What client_connect_poll reports for a tunnel that left its lane: nothing
// while a clean close left it data to read (client_connect_draining), then
// its error, or Cancelled when it has none.
client_connect_left :: proc(t: ^Client_Connect) -> (ready, idle: bool, error: Client_Error) {
	if client_connect_draining(t) {
		return true, true, .None
	}

	if t.error != .None {
		return t.ready, true, t.error
	}

	return t.ready, true, .Cancelled
}

// Keeps a lane that carries open tunnels from timing out on a request's
// deadline or cancel: the lane's own deadline is moved a second ahead and a
// finished request's cancel is dropped. An exchange in flight on the lane
// (pool_exchange_begin) keeps its own deadline and cancel, which end only
// that exchange (client_pump), never the tunnels beside it.
client_connect_lane_timer :: proc(c: ^Client) {
	if c.request_queued {
		return
	}

	c.deadline = time.tick_add(async.clock_tick(), time.Second)
	c.request.cancel = nil
	c.request.cancel_data = nil
}
