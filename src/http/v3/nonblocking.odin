package http3

import "shared:async/http"
import "core:crypto/x509"
import async "shared:async/runtime"
import "core:net"
import "core:time"

CLIENT_PUMP_TURNS :: 32
CLIENT_PUMP_SPAN :: 100 * time.Millisecond
CLIENT_DRAIN_DATAGRAMS :: 32
CLIENT_HANDSHAKE_WAIT :: 40 * time.Millisecond
CLIENT_MAX_WAIT :: time.Second

EXCHANGE_HANDSHAKE :: 1
EXCHANGE_REQUEST :: 2
EXCHANGE_DONE :: 3

Pool_Exchange :: struct {
	slot:    ^Pool_Slot,
	client:  ^Client,
	request: Client_Request,
	holder:  rawptr,
	phase:   u8,
}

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

		return true, !client_upload_drained(c, taken)
	}

	return true, false
}

client_upload_drained :: proc(c: ^Client, taken: i64) -> bool {
	upload := c.request.upload

	return c.request_queued &&
		upload != nil &&
		upload.next != nil &&
		!c.upload_ended &&
		c.upload_read != taken
}

client_socket :: proc(c: ^Client) -> (socket: net.UDP_Socket, ok: bool) {
	if c == nil || c.dead || !c.have_socket {
		return {}, false
	}

	return c.socket, true
}

deadline_tick :: proc(deadline: time.Time) -> time.Tick {
	if deadline == {} {
		return {}
	}

	left := i128(time.diff(async.clock_wall(), deadline))
	at := clamp(i128(async.clock_tick()._nsec) + left, 1, i128(max(i64)))

	return time.Tick{ _nsec = i64(at) }
}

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

CLIENT_APPLICATION_ERROR :: 0x0c

client_session_cache_return :: proc(c: ^Client) {
	c.session_cache = c.pool_sessions
}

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

client_response_status :: proc(c: ^Client) -> (status: http.HTTP_Status, ready: bool) {
	if c == nil || !c.have_status {
		return .None, false
	}

	return c.status, true
}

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

client_record_failure :: proc(c: ^Client, fallback: Client_Error) -> Client_Error {
	if c.err == .None {
		c.err = fallback
	}

	return c.err
}

client_connect_record_failure :: proc(t: ^Client_Connect, failure: Client_Error) -> Client_Error {
	if t.error == .None {
		t.error = failure
	}

	return t.error
}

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

pool_exchange_deadline :: proc(x: ^Pool_Exchange, deadline: time.Time) {
	if x == nil || x.client == nil {
		return
	}

	x.client.deadline = deadline_tick(deadline)
}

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

pool_exchange_end :: proc(x: ^Pool_Exchange) {
	if x == nil {
		return
	}

	c := x.client

	if c != nil && !c.dead && !c.adopted {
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

client_connect_left :: proc(t: ^Client_Connect) -> (ready, idle: bool, error: Client_Error) {
	if client_connect_draining(t) {
		return true, true, .None
	}

	if t.error != .None {
		return t.ready, true, t.error
	}

	return t.ready, true, .Cancelled
}

client_connect_lane_timer :: proc(c: ^Client) {
	if c.request_queued {
		return
	}

	c.deadline = time.tick_add(async.clock_tick(), time.Second)
	c.request.cancel = nil
	c.request.cancel_data = nil
}
