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

@(private = "file")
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
@(private = "file")
live_stall_run :: proc(t: ^testing.T, finish: bool) -> (server_complete, server_closed: bool) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	roots: tls.Cert_Pool
	added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem"))
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(&roots)

	s := new(Live)
	defer free(s)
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
