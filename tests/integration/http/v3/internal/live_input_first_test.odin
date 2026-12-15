package http3

// A connection on its own socket (live_step) takes in the datagrams already
// queued before it judges its handshake deadline: a server whose task was
// not scheduled past the deadline, while the client's last handshake flight
// sat in its socket, completes the handshake from it. A client that sent
// nothing more still fails at the deadline.

import "core:net"
import "core:testing"
import "core:time"
import "shared:async/tls"

// The handshake_timeout of the tests below: it leaves the handshake time to
// reach the point the test stalls at on a loaded host.
LIVE_STALL_HANDSHAKE :: 5 * time.Second
LIVE_STALL_PAST :: 300 * time.Millisecond

live_stall_ok :: proc(_: rawptr, _: ^Server_Request, response: ^Server_Response) -> Response_Status {
	response^ = {
		status = 200,
		body   = transmute([]u8)string("ok"),
	}
	return .Ready
}

// Steps the client and the server in turn. With finish set, until the client
// completed its handshake (its Finished went out, the server has not taken
// it); without, until the server answered the client's first flight and the
// client has not read the answer.
live_stall_run :: proc(t: ^testing.T, finish: bool) -> (server_complete, server_closed: bool) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	roots: tls.Cert_Pool
	added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem"))
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(&roots)

	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = live_stall_ok,
		handshake_timeout    = LIVE_STALL_HANDSHAKE,
	}
	port, ok := live_listen(s)
	if !testing.expect(t, ok, s.reason) {
		return
	}
	defer live_close(s)

	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {nonblocking = true}, context.allocator) == .None)
	defer pool_close(pool)
	holder := new(int)
	defer free(holder)
	x: Pool_Exchange
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "synthetic.invalid",
	}
	begun := pool_exchange_begin(
		pool,
		&x,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), 10 * time.Second),
		false,
		holder,
	)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	defer pool_exchange_end(&x)
	c := x.client
	started := time.tick_now()
	// The server's handshake deadline runs from its first datagram, which it
	// took no earlier than this.
	first: time.Tick

	reached := false
	for {
		_, _, _ = pool_exchange_step(&x)
		if finish && c.authed {
			// The client's Finished went out with this step.
			for _ in 0 ..< 8 {
				_, _, _ = pool_exchange_step(&x)
			}
			reached = true
			break
		}
		bytes := s.bytes_out
		_ = live_step(s)
		if first == {} && s.have_peer {
			first = time.tick_now()
		}
		if !finish && s.bytes_out > bytes && s.have_peer {
			// The server answered the client's first flight; the client never
			// reads it.
			reached = true
			break
		}
		if time.tick_since(started) > LIVE_STALL_HANDSHAKE {
			// A hang guard: the handshake never got there.
			break
		}
	}
	if !testing.expect(t, reached, "the handshake reached the point the test stalls at") {
		return
	}
	testing.expect(t, !s.complete, "the server has not completed its handshake yet")

	// The server's task is held past its handshake deadline.
	past := LIVE_STALL_HANDSHAKE + LIVE_STALL_PAST - time.tick_since(first)
	if past > 0 {
		time.sleep(past)
	}
	for _ in 0 ..< 32 {
		if !live_step(s) || s.complete || s.timeout_closing {
			break
		}
	}

	return s.complete, s.dead || s.timeout_closing
}

@(test)
live_step_takes_queued_datagrams_before_its_handshake_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	complete, closed := live_stall_run(t, true)
	testing.expectf(t, complete && !closed, "the handshake completed from the queued Finished: complete %v closed %v", complete, closed)
}

@(test)
live_step_handshake_deadline_still_ends_a_silent_client :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	complete, closed := live_stall_run(t, false)
	testing.expectf(t, !complete && closed, "the handshake timed out: complete %v closed %v", complete, closed)
}

// The idle timeout of the established-connection tests below, and how long
// the connection stays quiet before the client's request: the server's idle
// deadline runs from its last activity, the client's from its request, so
// the server can be held past its own deadline while the client's is still
// LIVE_IDLE_GAP away.
LIVE_IDLE_TIMEOUT :: 4 * time.Second
LIVE_IDLE_GAP :: 2 * time.Second

// One established connection on its own socket (live_step): a first
// exchange, then LIVE_IDLE_GAP of quiet. With ask set, the client then sends
// a second request on the same lane, which waits in the server's socket;
// the server's task is held LIVE_STALL_PAST past its idle deadline, and then
// steps. Returns whether the second request was answered, and whether the
// server closed the connection.
live_idle_stall_run :: proc(t: ^testing.T, ask: bool) -> (answered, server_closed: bool) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	roots: tls.Cert_Pool
	added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem"))
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(&roots)

	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = live_stall_ok,
		idle                 = {timeout = LIVE_IDLE_TIMEOUT},
	}
	port, ok := live_listen(s)
	if !testing.expect(t, ok, s.reason) {
		return
	}
	defer live_close(s)

	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {nonblocking = true, idle = {timeout = LIVE_IDLE_TIMEOUT}}, context.allocator) == .None)
	defer pool_close(pool)
	holder := new(int)
	defer free(holder)
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "synthetic.invalid",
	}

	// The first exchange, stepped in turn with the server.
	x: Pool_Exchange
	begun := pool_exchange_begin(pool, &x, {net.IP4_Loopback, port}, "synthetic.invalid", request, roots.roots[:roots.count], time.time_add(time.now(), 10 * time.Second), false, holder)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	started := time.tick_now()
	first_done := false
	for !first_done && time.tick_since(started) < 10 * time.Second {
		done, _, e := pool_exchange_step(&x)
		_ = live_step(s)
		if done {
			testing.expectf(t, e == .None, "the first exchange: %v", e)
			first_done = true
		}
	}
	lane := x.client
	pool_exchange_end(&x)
	if !testing.expect(t, first_done, "the first exchange completed") {
		return
	}
	// The server takes the client's last datagrams, until a receive finds
	// its socket empty (a step that finds nothing waits out the socket's
	// 40 ms receive timeout), then is not stepped again: its idle deadline
	// is at most LIVE_IDLE_TIMEOUT from now, and nothing of the client's
	// waits in its socket unless the client sends its second request. The
	// client's owner serves the idle lane in between (pool_maintain), as its
	// contract asks, so the lane has answered what the server sent last and
	// takes nothing in late after the gap.
	for _ in 0 ..< 2 {
		_ = pool_maintain(pool, time.time_add(time.now(), time.Second))
		for _ in 0 ..< 64 {
			_ = live_step(s)
			if s.receive_run == 0 {
				break
			}
		}
	}
	testing.expect(t, s.receive_run == 0, "the server took every datagram of the first exchange")
	quiet := time.tick_now()
	time.sleep(LIVE_IDLE_GAP)

	if ask {
		begun = pool_exchange_begin(pool, &x, {net.IP4_Loopback, port}, "synthetic.invalid", request, roots.roots[:roots.count], time.time_add(time.now(), 10 * time.Second), false, holder)
		if !testing.expectf(t, begun == .None && x.client == lane && x.client.adopted, "the second begin reused the lane: %v", begun) {
			return
		}
		for step := 0; step < 64 && !x.client.request_on_wire; step += 1 {
			_, _, _ = pool_exchange_step(&x)
		}
		testing.expect(t, x.client.request_on_wire, "the second request went out")
	}

	// The server's task is held past its idle deadline.
	past := LIVE_IDLE_TIMEOUT + LIVE_STALL_PAST - time.tick_since(quiet)
	if past > 0 {
		time.sleep(past)
	}
	for _ in 0 ..< 32 {
		if !live_step(s) || s.dead {
			break
		}
	}
	server_closed = s.dead

	if ask {
		// A hang guard: the answer comes in a few steps.
		for answer := time.tick_now(); time.tick_since(answer) < 10 * time.Second; {
			done, _, e := pool_exchange_step(&x)
			if !s.dead {
				_ = live_step(s)
			}
			if done {
				status, _ := client_response_status(x.client)
				answered = e == .None && status == 200
				break
			}
		}
		pool_exchange_end(&x)
	}

	return answered, server_closed
}

// An established connection that was quiet takes the request the client sent
// before the server's idle deadline, though the server's task ran only past
// it: the transport's own idle timer waits while the socket still gives
// datagrams (quic.Connection.idle_hold), as the handshake deadline does.
// Before, quic.idle_tick ended the connection the moment the server took
// the datagram in, and the request was lost.
@(test)
live_step_takes_a_queued_request_before_its_idle_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	answered, closed := live_idle_stall_run(t, true)
	testing.expectf(t, answered && !closed, "the queued request was served: answered %v closed %v", answered, closed)
}

@(test)
live_step_idle_timeout_still_ends_a_quiet_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	_, closed := live_idle_stall_run(t, false)
	testing.expect(t, closed, "the quiet connection closed at its idle timeout")
}
