package http3

import "core:mem"
import "core:net"
import "core:strings"
import "core:testing"
import "core:time"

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

@(private = "file")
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
	c.deadline = time.time_add(time.now(), -time.Second)
	wait, armed, write = client_next_wait(c)
	testing.expect(t, wait == 0 && armed && write)

	c.deadline = time.time_add(time.now(), 200 * time.Millisecond)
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

@(private = "file")
nonblocking_test_cancelled :: proc(data: rawptr) -> bool {
	return true
}

@(private = "file")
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
// the lane's error, or Network when it has none.
@(test)
pool_exchange_step_finishes_on_a_dead_lane :: proc(t: ^testing.T) {
	done, idle, error := pool_exchange_step(nil)
	testing.expect(t, done && idle && error == .Invalid_Request)
	x: Pool_Exchange
	done, idle, error = pool_exchange_step(&x)
	testing.expect(t, done && idle && error == .Invalid_Request)

	c := new(Client)
	defer free(c)
	c.dead = true
	x.client = c
	done, idle, error = pool_exchange_step(&x)
	testing.expect(t, done && idle && error == .Network)

	c.err = .Peer_Closed
	done, idle, error = pool_exchange_step(&x)
	testing.expect(t, done && idle && error == .Peer_Closed)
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
