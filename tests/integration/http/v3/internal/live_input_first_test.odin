package http3

import "core:net"
import "core:testing"
import "core:time"
import "shared:async/tls"

LIVE_STALL_HANDSHAKE :: 5 * time.Second
LIVE_STALL_PAST :: 300 * time.Millisecond

live_stall_ok :: proc(_: rawptr, _: ^Server_Request, response: ^Server_Response) -> Response_Status {
	response^ = {
		status = 200,
		body   = transmute([]u8)string("ok"),
	}
	return .Ready
}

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
	first: time.Tick

	reached := false
	for {
		_, _, _ = pool_exchange_step(&x)
		if finish && c.authed {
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
			reached = true
			break
		}
		if time.tick_since(started) > LIVE_STALL_HANDSHAKE {
			break
		}
	}
	if !testing.expect(t, reached, "the handshake reached the point the test stalls at") {
		return
	}
	testing.expect(t, !s.complete, "the server has not completed its handshake yet")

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

LIVE_IDLE_TIMEOUT :: 4 * time.Second
LIVE_IDLE_GAP :: 2 * time.Second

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
