package http3

import "core:mem"
import "core:net"
import "core:strings"
import "core:testing"
import "core:time"
import "shared:async/tls"

// Neither a missing nor a dead lane is pumped.
@(test)
client_pump_once_reports_a_missing_or_dead_lane :: proc(t: ^testing.T) {
	alive, idle := client_pump_once(nil)
	testing.expect(t, !alive && idle)
	c := new(Client)
	defer free(c)
	c.dead = true
	alive, idle = client_pump_once(c)
	testing.expect(t, !alive && idle)
}

nonblocking_test_next :: proc(data: rawptr, destination: []u8) -> (int, Upload_Status) {
	return 0, .Pending
}

// A pushed body ran dry only when it moved since taken, its source pushes
// (next) and it has not ended.
@(test)
client_upload_drained_needs_a_pushed_body_that_moved :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	pushed := Upload_Source {
		next = nonblocking_test_next,
	}
	c.request.upload = &pushed
	c.request_queued = true
	c.upload_read = 100
	testing.expect(t, client_upload_drained(c, 40))
	testing.expect(t, !client_upload_drained(c, 100))

	c.upload_ended = true
	testing.expect(t, !client_upload_drained(c, 40))
	c.upload_ended = false

	c.request_queued = false
	testing.expect(t, !client_upload_drained(c, 40))
	c.request_queued = true

	pulled := Upload_Source{}
	c.request.upload = &pulled
	testing.expect(t, !client_upload_drained(c, 40))
	c.request.upload = nil
	testing.expect(t, !client_upload_drained(c, 40))
}

// The socket is lent only while the lane lives and has one.
@(test)
client_socket_lends_a_live_lane_s_socket :: proc(t: ^testing.T) {
	_, ok := client_socket(nil)
	testing.expect(t, !ok)

	c := new(Client)
	defer free(c)
	c.socket = net.UDP_Socket(42)
	_, ok = client_socket(c)
	testing.expect(t, !ok)

	c.have_socket = true
	socket: net.UDP_Socket
	socket, ok = client_socket(c)
	testing.expect(t, ok && socket == net.UDP_Socket(42))

	c.dead = true
	_, ok = client_socket(c)
	testing.expect(t, !ok)
}

// No timer without a live lane and its socket; the handshake's wait before
// adoption; at most CLIENT_MAX_WAIT after it, less when the request's
// deadline comes first; and a held datagram asks to wait for write.
@(test)
client_next_wait_bounds_the_sleep :: proc(t: ^testing.T) {
	wait, armed, write := client_next_wait(nil)
	testing.expect(t, wait == 0 && !armed && !write)

	c := new(Client)
	defer free(c)
	wait, armed, write = client_next_wait(c)
	testing.expect(t, wait == 0 && !armed && !write)

	c.have_socket = true
	wait, armed, write = client_next_wait(c)
	testing.expect(t, wait == CLIENT_HANDSHAKE_WAIT && armed && !write)

	c.pending_output.n = 1
	wait, armed, write = client_next_wait(c)
	testing.expect(t, wait == CLIENT_HANDSHAKE_WAIT && armed && write)

	// Adopted with a held datagram: the transport's timers wait for the
	// socket, so only the ceiling and the deadline count.
	c.adopted = true
	wait, armed, write = client_next_wait(c)
	testing.expect(t, wait == CLIENT_MAX_WAIT && armed && write)

	c.request_queued = true
	c.deadline = time.tick_add(time.tick_now(), -time.Second)
	wait, armed, write = client_next_wait(c)
	testing.expect(t, wait == 0 && armed && write)

	c.deadline = time.tick_add(time.tick_now(), 200 * time.Millisecond)
	wait, armed, write = client_next_wait(c)
	testing.expectf(t, wait > 0 && wait <= 200 * time.Millisecond && armed && write, "wait %v", wait)

	// A response that arrived lifts the deadline.
	c.response_ready = true
	wait, armed, write = client_next_wait(c)
	testing.expect(t, wait == CLIENT_MAX_WAIT && armed && write)

	c.dead = true
	wait, armed, write = client_next_wait(c)
	testing.expect(t, wait == 0 && !armed && !write)
}

// The earliest wait among the lanes no exchange holds: a held lane is its
// holder's, a dead lane or an empty slot has none, and an abandoned handshake
// is due now; nothing armed without an idle open lane.
@(test)
pool_next_wait_takes_the_earliest_idle_lane :: proc(t: ^testing.T) {
	wait, armed := pool_next_wait(nil)
	testing.expect(t, wait == 0 && !armed)

	pool := new(Pool)
	defer free(pool)
	wait, armed = pool_next_wait(pool)
	testing.expect(t, wait == 0 && !armed)

	// Adopted, with nothing armed by its transport: the ceiling.
	idle := new(Client)
	defer free(idle)
	idle.have_socket, idle.adopted = true, true
	pool.slots[3].client = idle
	wait, armed = pool_next_wait(pool)
	testing.expect(t, wait == CLIENT_MAX_WAIT && armed)

	// A lane no exchange holds before its handshake completed was abandoned:
	// it is due now, for pool_maintain to close it.
	early := new(Client)
	defer free(early)
	early.have_socket = true
	pool.slots[7].client = early
	wait, armed = pool_next_wait(pool)
	testing.expect(t, wait == 0 && armed)

	pool.slots[7].holds = 1
	wait, armed = pool_next_wait(pool)
	testing.expect(t, wait == CLIENT_MAX_WAIT && armed)

	idle.dead = true
	wait, armed = pool_next_wait(pool)
	testing.expect(t, wait == 0 && !armed)
}

@(test)
client_response_status_once_the_head_arrived :: proc(t: ^testing.T) {
	status, ready := client_response_status(nil)
	testing.expect(t, status == 0 && !ready)

	c := new(Client)
	defer free(c)
	c.status = 204
	status, ready = client_response_status(c)
	testing.expect(t, status == 0 && !ready)

	c.have_status = true
	status, ready = client_response_status(c)
	testing.expect(t, status == 204 && ready)
}

@(test)
client_response_and_trailer_fields_by_index :: proc(t: ^testing.T) {
	_, ok := client_response_field(nil, 0)
	testing.expect(t, !ok)
	_, ok = client_trailer_field(nil, 0)
	testing.expect(t, !ok)

	c := new(Client)
	defer free(c)
	assert(client_save_header(c, {name = "content-type", value = "text/plain"}))
	assert(client_save_header(c, {name = "x-empty", value = ""}))
	assert(client_save_trailer(c, {name = "grpc-status", value = "0"}))

	field: Field
	field, ok = client_response_field(c, 0)
	testing.expect(t, ok && field.name == "content-type" && field.value == "text/plain")
	field, ok = client_response_field(c, 1)
	testing.expect(t, ok && field.name == "x-empty" && field.value == "")
	field, ok = client_trailer_field(c, 0)
	testing.expect(t, ok && field.name == "grpc-status" && field.value == "0")

	for index in ([]int{-1, 2, 64}) {
		_, ok = client_response_field(c, index)
		testing.expectf(t, !ok, "header %d", index)
	}

	for index in ([]int{-1, 1, 32}) {
		_, ok = client_trailer_field(c, index)
		testing.expectf(t, !ok, "trailer %d", index)
	}
}

nonblocking_test_cancelled :: proc(data: rawptr) -> bool {
	return true
}

exchange_is_zero :: proc(x: ^Pool_Exchange) -> bool {
	for b in mem.ptr_to_bytes(x) {
		if b != 0 {
			return false
		}
	}

	return true
}

// Every refusal pool_exchange_begin makes before it admits a lane: no
// connection is touched and the exchange holds nothing.
@(test)
pool_exchange_begin_refuses_before_admission :: proc(t: ^testing.T) {
	address := net.Endpoint{net.IP4_Loopback, 4433}
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "example.test",
	}
	later := time.time_add(time.now(), time.Minute)
	testing.expect_value(t, pool_exchange_begin(nil, nil, address, "example.test", request, nil, later, false, nil), Client_Error.Invalid_Request)

	pool := new(Pool)
	defer free(pool)
	x: Pool_Exchange
	x.phase = 9
	testing.expect_value(t, pool_exchange_begin(nil, &x, address, "example.test", request, nil, later, false, nil), Client_Error.Invalid_Request)
	testing.expect(t, exchange_is_zero(&x))

	// A blocking pool is refused.
	testing.expect_value(t, pool_exchange_begin(pool, &x, address, "example.test", request, nil, later, false, nil), Client_Error.Invalid_Request)

	pool.config.nonblocking = true
	invalid := request
	invalid.target = "relative"
	testing.expect_value(t, pool_exchange_begin(pool, &x, address, "example.test", invalid, nil, later, false, nil), Client_Error.Invalid_Request)

	pool.config.max_lanes = POOL_CAP + 1
	testing.expect_value(t, pool_exchange_begin(pool, &x, address, "example.test", request, nil, later, false, nil), Client_Error.Invalid_Request)
	pool.config.max_lanes = 0

	cancelled := request
	cancelled.cancel = nonblocking_test_cancelled
	testing.expect_value(t, pool_exchange_begin(pool, &x, address, "example.test", cancelled, nil, later, false, nil), Client_Error.Cancelled)

	long_name := strings.repeat("a", 257, context.temp_allocator)
	testing.expect_value(t, pool_exchange_begin(pool, &x, address, "", request, nil, later, false, nil), Client_Error.Protocol)
	testing.expect_value(t, pool_exchange_begin(pool, &x, address, long_name, request, nil, later, false, nil), Client_Error.Protocol)
	testing.expect_value(t, pool_exchange_begin(pool, &x, {net.IP4_Loopback, 0}, "example.test", request, nil, later, false, nil), Client_Error.Protocol)

	earlier := time.time_add(time.now(), -time.Second)
	testing.expect_value(t, pool_exchange_begin(pool, &x, address, "example.test", request, nil, earlier, false, nil), Client_Error.Deadline)
	testing.expect(t, exchange_is_zero(&x))

	for slot in pool.slots {
		testing.expect(t, !slot.used && slot.client == nil)
	}
}

// An exchange without a lane is invalid; one whose lane died is done with
// the lane's error, or Network when it has none, on its first step and on
// every later one: a lane that died in silence is never read as a completed
// response (error .None) on the next call. Both phases: the handshake (1)
// and the request (0, a lane reused at once).
@(test)
pool_exchange_step_finishes_on_a_dead_lane :: proc(t: ^testing.T) {
	done, idle, error := pool_exchange_step(nil)
	testing.expect(t, done && idle && error == .Invalid_Request)
	empty: Pool_Exchange
	done, idle, error = pool_exchange_step(&empty)
	testing.expect(t, done && idle && error == .Invalid_Request)

	for phase in ([]u8{0, 1}) {
		for lane_error in ([]Client_Error{.None, .Peer_Closed}) {
			c := new(Client)
			defer free(c)
			c.dead = true
			c.err = lane_error
			want := lane_error if lane_error != .None else Client_Error.Network
			x := Pool_Exchange {
				client = c,
				phase  = phase,
			}
			for call in 0 ..< 3 {
				done, idle, error = pool_exchange_step(&x)
				testing.expectf(t, done && idle && error == want, "phase %d, lane error %v, call %d: done %v idle %v error %v", phase, lane_error, call, done, idle, error)
			}
			testing.expect_value(t, c.err, want)
		}
	}
}

// Ending an exchange abandons its request, gives back one hold of its
// holder and leaves the exchange zero.
@(test)
pool_exchange_end_releases_the_request_and_one_hold :: proc(t: ^testing.T) {
	pool_exchange_end(nil)

	c := new(Client)
	defer free(c)
	holder, other: int
	slot := Pool_Slot {
		client = c,
		holder = &holder,
		holds  = 2,
	}
	c.request_queued = true
	c.request.target = "/"
	x := Pool_Exchange {
		slot   = &slot,
		client = c,
		holder = &holder,
	}
	pool_exchange_end(&x)
	testing.expect(t, exchange_is_zero(&x))
	testing.expect(t, !c.request_queued && c.request.target == "")
	testing.expect(t, slot.holds == 1 && slot.holder == rawptr(&holder))

	x = {slot = &slot, client = c, holder = &other}
	pool_exchange_end(&x)
	testing.expect(t, slot.holds == 1 && slot.holder == rawptr(&holder))

	x = {slot = &slot, client = c, holder = &holder}
	pool_exchange_end(&x)
	testing.expect(t, slot.holds == 0 && slot.holder == nil)

	// A dead lane is only released.
	c.dead = true
	c.request_queued = true
	x = {slot = &slot, client = c}
	pool_exchange_end(&x)
	testing.expect(t, exchange_is_zero(&x) && !c.request_queued)
}

// Every refusal pool_connect_begin makes before it admits a lane.
@(test)
pool_connect_begin_refuses_before_admission :: proc(t: ^testing.T) {
	address := net.Endpoint{net.IP4_Loopback, 4433}
	request := Client_Request {
		method    = "CONNECT",
		protocol  = "websocket",
		target    = "/chat",
		authority = "example.test",
	}
	later := time.time_add(time.now(), time.Minute)
	tunnel: Client_Connect
	testing.expect_value(t, pool_connect_begin(nil, address, "example.test", request, nil, later, &tunnel, false, nil), Client_Error.Invalid_Request)

	pool := new(Pool)
	defer free(pool)
	testing.expect_value(t, pool_connect_begin(pool, address, "example.test", request, nil, later, &tunnel, false, nil), Client_Error.Invalid_Request)

	pool.config.nonblocking = true
	testing.expect_value(t, pool_connect_begin(pool, address, "example.test", request, nil, later, nil, false, nil), Client_Error.Invalid_Request)

	c := new(Client)
	defer free(c)
	tunnel.owner = c
	testing.expect_value(t, pool_connect_begin(pool, address, "example.test", request, nil, later, &tunnel, false, nil), Client_Error.Invalid_Request)
	tunnel.owner = nil

	get := request
	get.method = "GET"
	testing.expect_value(t, pool_connect_begin(pool, address, "example.test", get, nil, later, &tunnel, false, nil), Client_Error.Invalid_Request)
	no_protocol := request
	no_protocol.protocol = ""
	testing.expect_value(t, pool_connect_begin(pool, address, "example.test", no_protocol, nil, later, &tunnel, false, nil), Client_Error.Invalid_Request)
	testing.expect_value(t, pool_connect_begin(pool, {net.IP4_Loopback, 0}, "example.test", request, nil, later, &tunnel, false, nil), Client_Error.Invalid_Request)

	earlier := time.time_add(time.now(), -time.Second)
	testing.expect_value(t, pool_connect_begin(pool, address, "example.test", request, nil, earlier, &tunnel, false, nil), Client_Error.Deadline)
	testing.expect(t, tunnel.owner == nil)

	for slot in pool.slots {
		testing.expect(t, !slot.used && slot.client == nil)
	}
}

// A tunnel that left its lane reports why: its own error, or Cancelled.
@(test)
client_connect_poll_reports_a_tunnel_without_a_lane :: proc(t: ^testing.T) {
	later := time.time_add(time.now(), time.Minute)
	ready, idle, error := client_connect_poll(nil, later)
	testing.expect(t, !ready && idle && error == .Invalid_Request)

	tunnel: Client_Connect
	ready, idle, error = client_connect_poll(&tunnel, later)
	testing.expect(t, !ready && idle && error == .Cancelled)

	tunnel.error = .Request_Rejected
	ready, idle, error = client_connect_poll(&tunnel, later)
	testing.expect(t, !ready && idle && error == .Request_Rejected)

	tunnel.ready = true
	tunnel.error = .Protocol
	ready, idle, error = client_connect_poll(&tunnel, later)
	testing.expect(t, ready && idle && error == .Protocol)
}

// A tunnel whose lane died, or whose deadline passed, reports that failure
// on the poll that finds it and on every later one, though it has left its
// lane: the first failure is kept, never turned into Cancelled.
@(test)
client_connect_poll_keeps_the_first_failure :: proc(t: ^testing.T) {
	later := time.time_add(time.now(), time.Minute)
	earlier := time.time_add(time.now(), -time.Second)

	Case :: struct {
		opening:    bool,
		lane_error: Client_Error,
		deadline:   time.Time,
		want:       Client_Error,
	}
	cases := []Case {
		{opening = true, lane_error = .None, deadline = later, want = .Network},
		{opening = true, lane_error = .Peer_Closed, deadline = later, want = .Peer_Closed},
		{opening = false, lane_error = .None, deadline = later, want = .Network},
		{opening = false, lane_error = .Peer_Closed, deadline = later, want = .Peer_Closed},
		{opening = true, lane_error = .None, deadline = earlier, want = .Deadline},
		{opening = false, lane_error = .None, deadline = earlier, want = .Deadline},
	}

	for test_case, index in cases {
		c := new(Client)
		defer free(c)
		c.dead = true
		c.err = test_case.lane_error
		tunnel := new(Client_Connect)
		defer free(tunnel)
		tunnel.owner = c
		tunnel.opening = test_case.opening
		tunnel.stream.id = max(u64)
		c.tunnels[0] = tunnel

		for call in 0 ..< 3 {
			ready, idle, error := client_connect_poll(tunnel, test_case.deadline)
			testing.expectf(t, !ready && idle && error == test_case.want, "case %d, call %d: ready %v idle %v error %v", index, call, ready, idle, error)
		}
		testing.expect(t, tunnel.owner == nil && c.tunnels[0] == nil)
	}
}

// A tunnel already answered whose lane dies under it fails with the lane's
// error and leaves the lane, on that poll and on every later one, as the
// blocking client_connect_step reports c.err. Before, the poll kept
// reporting the tunnel open on a lane that no timer would wake again.
@(test)
client_connect_poll_fails_a_ready_tunnel_on_a_dead_lane :: proc(t: ^testing.T) {
	later := time.time_add(time.now(), time.Minute)

	for lane_error in ([]Client_Error{.None, .Protocol, .Peer_Closed}) {
		c := new(Client)
		defer free(c)
		c.dead = true
		c.err = lane_error
		tunnel := new(Client_Connect)
		defer free(tunnel)
		tunnel.owner = c
		tunnel.ready = true
		tunnel.status = 200
		tunnel.stream.accepted = true
		tunnel.stream.id = 0
		c.tunnels[0] = tunnel
		want := lane_error if lane_error != .None else Client_Error.Network

		for call in 0 ..< 3 {
			ready, idle, error := client_connect_poll(tunnel, later)
			testing.expectf(t, ready && idle && error == want, "lane error %v, call %d: ready %v idle %v error %v", lane_error, call, ready, idle, error)
		}
		testing.expect(t, tunnel.owner == nil && !client_has_tunnels(c), "the tunnel kept its dead lane")
		testing.expect(t, client_retire_ready(c), "a dead lane without tunnels is retired")
	}
}

nonblocking_test_never :: proc(data: rawptr) -> bool {
	return false
}

// A tunnel polled beside an exchange in flight on its lane leaves the
// exchange's deadline and cancel alone; on a lane with no exchange it keeps
// the lane's timer a second ahead and drops a finished request's cancel.
// pool_connect_begin on such a lane leaves the exchange's deadline too.
@(test)
client_connect_poll_leaves_an_exchange_s_deadline_and_cancel :: proc(t: ^testing.T) {
	later := time.time_add(time.now(), time.Minute)
	exchange_deadline := time.tick_add(time.tick_now(), 30 * time.Second)

	for queued in ([]bool{true, false}) {
		c := new(Client)
		defer free(c)
		c.dead = true
		c.request_queued = queued
		c.deadline = exchange_deadline
		c.request.cancel = nonblocking_test_never
		tunnel := new(Client_Connect)
		defer free(tunnel)
		tunnel.owner = c
		tunnel.ready = true
		c.tunnels[0] = tunnel
		_, _, _ = client_connect_poll(tunnel, later)

		if queued {
			testing.expect(t, c.deadline == exchange_deadline, "the tunnel moved the exchange's deadline")
			testing.expect(t, c.request.cancel != nil, "the tunnel dropped the exchange's cancel")
		} else {
			testing.expect(t, c.deadline != exchange_deadline && time.tick_diff(time.tick_now(), c.deadline) <= time.Second, "the lane's timer was not moved ahead")
			testing.expect(t, c.request.cancel == nil, "a finished request's cancel was kept")
		}
	}

	pool := new(Pool)
	defer free(pool)
	pool.config.nonblocking = true
	c := new(Client)
	defer free(c)
	c.authed = true
	c.request_queued = true
	c.deadline = exchange_deadline
	slot := &pool.slots[0]
	slot.used = true
	slot.port = 443
	slot.origin_len = copy(slot.origin[:], "example.test")
	slot.roots_identity = tls.quic_roots_identity(nil)
	slot.client = c
	request := Client_Request {
		method    = "CONNECT",
		protocol  = "websocket",
		target    = "/chat",
		authority = "example.test",
	}
	tunnel: Client_Connect
	error := pool_connect_begin(pool, {net.IP4_Loopback, 443}, "example.test", request, nil, later, &tunnel, true, nil)
	testing.expect_value(t, error, Client_Error.None)
	testing.expect(t, tunnel.owner == c, "the tunnel did not take the lane")
	testing.expect(t, c.deadline == exchange_deadline, "pool_connect_begin moved the exchange's deadline")
	client_connect_detach(&tunnel)
}

// A tunnel its lane's clean close detached with data left to read is not
// reported ended until connect_read has taken the data; then the poll
// reports the clean close.
@(test)
client_connect_poll_lets_a_clean_close_s_data_be_read :: proc(t: ^testing.T) {
	later := time.time_add(time.now(), time.Minute)
	tunnel: Client_Connect
	tunnel.ready = true
	tunnel.error = .Peer_Closed
	tunnel.stream.accepted = true
	tunnel.stream.remote_fin = true
	tunnel.stream.input_n = copy(tunnel.stream.input[:], "bye")
	ready, idle, error := client_connect_poll(&tunnel, later)
	testing.expect(t, ready && idle && error == .None, "data left to read")
	testing.expect_value(t, client_connect_step(&tunnel, later), Client_Error.None)
	buffer: [8]u8
	n, status := connect_read(&tunnel.stream, buffer[:])
	testing.expect(t, n == 3 && status == .None && string(buffer[:n]) == "bye")
	_, status = connect_read(&tunnel.stream, buffer[:])
	testing.expect_value(t, status, Connect_IO_Status.End)
	ready, idle, error = client_connect_poll(&tunnel, later)
	testing.expect(t, ready && idle && error == .Peer_Closed, "the clean close once the data was read")

	// A reset tunnel's data is not delivered.
	tunnel.stream.input_n = 1
	tunnel.stream.cancelled = true
	_, _, error = client_connect_poll(&tunnel, later)
	testing.expect_value(t, error, Client_Error.Peer_Closed)
}

// A caller's wall-clock deadline becomes a tick once: zero stays zero, the
// offset from now is kept, a far deadline does not wrap and a past one has
// passed.
@(test)
deadline_tick_maps_zero_to_zero_and_keeps_the_offset :: proc(t: ^testing.T) {
	testing.expect(t, deadline_tick({}) == time.Tick{})

	span := 10 * time.Second
	before := time.tick_now()
	got := deadline_tick(time.time_add(time.now(), span))
	after := time.tick_now()
	testing.expect(t, time.tick_diff(before, got) >= span - time.Second)
	testing.expect(t, time.tick_diff(after, got) <= span + time.Second)

	far := deadline_tick(time.Time{_nsec = max(i64)})
	testing.expect(t, time.tick_diff(time.tick_now(), far) > 0)

	past := deadline_tick(time.time_add(time.now(), -time.Minute))
	testing.expect(t, time.tick_diff(time.tick_now(), past) <= 0)
	testing.expect(t, tick_passed(past))
}

// The client's due check reads its monotonic deadline.
@(test)
client_due_reads_the_monotonic_deadline :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.deadline = time.tick_add(time.tick_now(), time.Hour)
	testing.expect(t, !client_due(c))
	c.deadline = {}
	testing.expect(t, client_due(c))
}

// A lane held only by its pacer, at a 100 us RTT and with no ACK coming to wake
// it, sleeps until the pacer releases its next datagram within the
// millisecond, so it sends at its pacing rate (pace_one_millisecond).
@(test)
client_next_wait_wakes_a_paced_lane_within_the_millisecond :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.have_socket = true
	c.adopted = true
	c.transport.initialized = true
	c.transport.phase = .Established
	c.transport.model.initialized = true
	c.transport.model.max_datagram_size = 1200

	wait_of :: proc(user: rawptr) -> (time.Duration, bool) {
		wait, armed, _ := client_next_wait((^Client)(user))
		return wait, armed
	}

	sent := pace_one_millisecond(t, &c.transport.model, wait_of, c)
	testing.expectf(t, sent >= 12, "sent %d datagrams in 1 ms, want 12", sent)
}
