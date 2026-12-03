package http3

// The HTTP/3 client's idle timeout against a server that negotiates 400 ms:
// Saba's former http3_idle client cases (an aioquic server with a 400 ms idle
// timeout), with the pool's own idle timeout set to 400 ms as Saba's client
// had it.
//
// pool: the exchange reports the idle period it negotiated (RFC 9000 section
// 10.1: 400 ms, never less than three PTOs); once that period passes in
// silence, the next request goes out on a new connection.
// authenticated: a response that takes longer than the idle period, while the
// server sends authenticated PINGs (queued on the server's connection from
// the listener's thread, as aioquic's peer did), keeps the connection alive:
// the response arrives, and the next request reuses the connection unless
// the PTO of a loaded host left it near its idle timeout.

import "core:fmt"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

CLIENT_IDLE :: 400 * time.Millisecond

Idle_Server :: struct {
	listener:   Listener,
	stop:       bool,
	// The slow response is held this long, with PINGs every ping_every.
	hold:       time.Duration,
	ping_every: time.Duration,
	slow_since: time.Tick,
	slow:       bool,
	pings:      int,
	calls:      int,
	// The idle period the server's connection computes now (RFC 9000
	// section 10.1: never less than three PTOs, which grow under load).
	effective:  time.Duration,
}

idle_server_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Idle_Server)user

	if r.target == "/slow" {
		if !s.slow {
			s.slow = true
			s.calls += 1
			s.slow_since = time.tick_now()
		}

		// Held past twice the idle period the server computes, and another
		// negotiated period, so that the connection outlives it only through
		// the PINGs: the client computes its own from its own PTO, which a
		// loaded host can make larger than the server's (3.7 s against a
		// 3.5 s hold at load 300).
		if held := time.tick_since(s.slow_since); held < s.hold || held < 2 * s.effective + CLIENT_IDLE {
			return .Pending
		}
	} else {
		s.calls += 1
	}

	response^ = {
		status = 200,
		body   = transmute([]u8)string("idle-ok"),
	}

	return .Ready
}

idle_server_run :: proc(s: ^Idle_Server) {
	last := time.tick_now()

	for !sync.atomic_load(&s.stop) {
		listener_step(&s.listener)

		for p in s.listener.peers {
			if p != nil && p.adopted {
				timing := quic.timing_stats(&p.transport, transport_now())
				s.effective = time.Duration(timing.effective_timeout_ms) * time.Millisecond
			}
		}

		if s.ping_every > 0 && s.slow && time.tick_since(last) >= s.ping_every {
			last = time.tick_now()

			for p in s.listener.peers {
				if p != nil && p.adopted && quic.queue_ping(&p.transport) == .None {
					s.pings += 1
				}
			}
		}

		thread.yield()
	}
}

idle_server_start :: proc(t: ^testing.T, s: ^Idle_Server, store: ^^tls.Certificate) -> (int, ^thread.Thread) {
	store^ = retry_test_store(t)
	s.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store^,
		on_request      = idle_server_handler,
		on_request_user = s,
		idle            = {timeout = CLIENT_IDLE},
	}
	port, ok := listener_listen(&s.listener)
	assert(ok)

	return port, thread.create_and_start_with_poly_data(s, idle_server_run)
}

idle_server_stop :: proc(s: ^Idle_Server, worker: ^thread.Thread, store: ^^tls.Certificate) {
	sync.atomic_store(&s.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	listener_close(&s.listener)
	tls.certificate_destroy(store^)
}

idle_exchange :: proc(pool: ^Pool, port: int, roots: ^tls.Cert_Pool, target: string) -> Client_Result {
	return pool_exchange_request(
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = target, authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
}

@(test)
h3_client_pool_reports_and_honours_the_negotiated_idle_timeout :: proc(t: ^testing.T) {
	s := new(Idle_Server)
	defer free(s)
	store: ^tls.Certificate
	port, worker := idle_server_start(t, s, &store)
	defer idle_server_stop(s, worker, &store)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	pool.config = {
		max_lanes = 1,
		idle = {timeout = CLIENT_IDLE},
	}
	first := idle_exchange(pool, port, &roots, "/probe")
	timing := first.timing
	testing.expectf(t, first.error == .None && first.status == 200, "first: error=%v", first.error)
	testing.expectf(
		t,
		timing.negotiated_timeout_ms == 400 &&
		timing.effective_timeout_ms >= 3 * timing.base_pto_ms &&
		timing.effective_timeout_ms >= 400 &&
		timing.remaining_ms > 0,
		"first: timing %v",
		timing,
	)
	// Silence past the idle period: the connection is gone on both ends.
	time.sleep(time.Duration(timing.effective_timeout_ms) * time.Millisecond + 300 * time.Millisecond)
	second := idle_exchange(pool, port, &roots, "/probe")
	testing.expectf(t, second.error == .None && second.status == 200, "second: error=%v", second.error)
	testing.expectf(t, second.requests == 1, "second: request %d of its connection", second.requests)
	testing.expect_value(t, s.listener.admitted, 2)
	testing.expect_value(t, s.calls, 2)
}

@(test)
h3_client_stays_alive_on_server_pings_past_the_idle_timeout :: proc(t: ^testing.T) {
	s := new(Idle_Server)
	defer free(s)
	// Past the longest idle period the client may compute before it has an
	// RTT sample (three PTOs of about a second each), a PING every fifth of
	// the negotiated period.
	s.hold = 3500 * time.Millisecond
	s.ping_every = CLIENT_IDLE / 5
	store: ^tls.Certificate
	port, worker := idle_server_start(t, s, &store)
	defer idle_server_stop(s, worker, &store)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	pool.config = {
		max_lanes = 1,
		idle = {timeout = CLIENT_IDLE},
	}
	start := time.tick_now()
	slow := idle_exchange(pool, port, &roots, "/slow")
	elapsed := time.tick_since(start)
	testing.expectf(
		t,
		slow.error == .None && slow.status == 200 && string(slow.body[:slow.body_len]) == "idle-ok",
		"slow: error=%v reason=%s",
		slow.error,
		string(slow.reason[:slow.reason_len]),
	)
	// The client's idle period is three of its own PTOs when those pass
	// 400 ms (RFC 9000 section 10.1), and the server cannot see them: at load
	// 500 it was 5.9 s against a hold the server based on its own 2.5 s.
	// Then the response arriving shows nothing about the PINGs; it is
	// logged, and the test still requires the response and the PINGs.
	client_idle := time.Duration(slow.timing.effective_timeout_ms) * time.Millisecond
	if elapsed <= client_idle {
		fmt.eprintfln("the client's idle period (%v, from its PTO) outgrew the hold (%v): the PINGs were not needed this time", client_idle, elapsed)
	}
	testing.expectf(t, s.pings >= 5, "only %d PINGs", s.pings)
	// The lane is reused unless it is near its idle timeout when the next
	// request picks it: quiet for the negotiated 400 ms less one PTO
	// (client_idle_stale). On a loaded host the PTO grows toward 400 ms, and
	// the time between the two requests is then enough to retire the lane;
	// the next request opens a new one, as it must (RFC 9000 section
	// 10.1.2). Either way the next request is served, and the connection
	// that carried the slow response outlived the idle period above.
	lane := pool.slots[0].client
	quiet_ms := transport_now() - lane.transport.idle.last_activity
	pto_ms := quic.recovery_base_pto(&lane.transport.model)
	next := idle_exchange(pool, port, &roots, "/probe")
	testing.expectf(t, next.error == .None && next.status == 200, "next: error=%v", next.error)
	if next.requests == 2 {
		testing.expect_value(t, s.listener.admitted, 1)
	} else {
		fmt.eprintfln("the lane was retired near its idle timeout: quiet %d ms, PTO %d ms, negotiated %d ms", quiet_ms, pto_ms, slow.timing.negotiated_timeout_ms)
		testing.expectf(t, next.requests == 1 && s.listener.admitted == 2, "next: request %d of its connection, %d admitted", next.requests, s.listener.admitted)
	}
}
