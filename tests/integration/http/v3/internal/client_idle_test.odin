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
	listener:   Server,
	stop:       bool,
	// The slow response is held until release is set, with PINGs every
	// ping_every meanwhile.
	release:    bool,
	ping_every: time.Duration,
	slow:       bool,
	pings:      int,
	calls:      int,
	// Once the client's driving thread is held (frozen) the server is not
	// stepped again: it sends nothing more, not even ACKs.
	freeze:     bool,
	frozen:     bool,
	// How long the server thread sleeps after each step, as a loaded host's
	// scheduler may hold it: a datagram the client sends after its request
	// then arrives in a later step than the one that ran the handler.
	step_pause: time.Duration,
	// The server's own idle clock is held at now: a client that sends
	// nothing while its thread is held does not lose the connection at the
	// server, so only the client's timer is under test.
	keep_open:  bool,
}

idle_server_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Idle_Server)user

	if r.target == "/slow" {
		if !s.slow {
			s.slow = true
			s.calls += 1
		}

		// Held until the client's lane outlived its own idle period
		// (h3_client_stays_alive_on_server_pings_past_the_idle_timeout).
		if !sync.atomic_load(&s.release) {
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
		if s.freeze && sync.atomic_load(&s.frozen) {
			time.sleep(time.Millisecond)
			continue
		}
		listener_step(&s.listener)

		if s.step_pause > 0 {
			time.sleep(s.step_pause)
		}

		if s.keep_open {
			for p in s.listener.peers {
				if p != nil && p.adopted {
					p.transport.idle.last_activity = transport_now_us()
				}
			}
		}

		if s.ping_every > 0 && s.slow && time.tick_since(last) >= s.ping_every {
			last = time.tick_now()

			for p in s.listener.peers {
				if p != nil && p.adopted && quic.queue_ping(&p.transport) == .None {
					sync.atomic_add(&s.pings, 1)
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

idle_exchange :: proc(pool: ^Pool, port: int, roots: ^tls.Cert_Pool, target: string) -> (result: Client_Result) {
	pool_exchange_request(
		&result,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = target, authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)

	return result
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

// Drives one exchange on the non-blocking pool to its end, and calls
// waiting, if given, each time the lane has nothing to do.
idle_nb_exchange :: proc(pool: ^Pool, port: int, roots: ^tls.Cert_Pool, target: string, waiting: proc(c: ^Client, data: rawptr) = nil, data: rawptr = nil) -> (result: ^Client_Result, error: Client_Error) {
	x: Pool_Exchange
	begun := pool_exchange_begin(
		pool,
		&x,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = target, authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		false,
		nil,
	)
	result = new(Client_Result)
	if begun != .None {
		result.error = begun
		return result, begun
	}
	defer pool_exchange_end(&x)
	// A hang guard: the exchange's own deadline is E2E_EXCHANGE_WAIT.
	for {
		done, idle, e := pool_exchange_step(&x)
		if done {
			client_result_write(x.client, result)
			result.error = e
			return result, e
		}
		if waiting != nil {
			waiting(x.client, data)
		}
		if idle {
			time.sleep(time.Millisecond)
		}
	}
}

// What the test below watches while its slow response is held.
Idle_Watch :: struct {
	server:  ^Idle_Server,
	started: time.Tick,
	// The longest idle period the lane computed while it waited.
	longest: time.Duration,
	// How long the lane had waited when the server let the response go.
	released: time.Duration,
}

// The client's lane waits for the slow response, which the server holds
// while it sends authenticated PINGs (queued on its connection from the
// listener's thread, as aioquic's peer did). The test drives a non-blocking
// pool itself, so it reads the lane's own idle period as it waits (three of
// its PTOs when those pass the negotiated 400 ms, RFC 9000 section 10.1,
// which a loaded host makes several seconds), and lets the server answer
// only once the lane has waited past that period and one more negotiated
// period, five PINGs at least. The response arrives on the same
// connection, so the PINGs kept it alive past its idle period; the next
// request reuses it unless the near-idle rule retires it.
@(test)
h3_client_stays_alive_on_server_pings_past_the_idle_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	s := new(Idle_Server)
	defer free(s)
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
	assert(pool_init(pool, {nonblocking = true, max_lanes = 1, idle = {timeout = CLIENT_IDLE}}, context.allocator) == .None)
	watch := Idle_Watch {
		server  = s,
		started = time.tick_now(),
	}
	slow, _ := idle_nb_exchange(pool, port, &roots, "/slow", proc(c: ^Client, data: rawptr) {
		w := cast(^Idle_Watch)data
		if !c.adopted || sync.atomic_load(&w.server.release) {
			return
		}
		timing := quic.timing_stats(&c.transport, transport_now_us())
		w.longest = max(w.longest, time.Duration(timing.effective_timeout_ms) * time.Millisecond)
		waited := time.tick_since(w.started)
		if waited > w.longest + CLIENT_IDLE && sync.atomic_load(&w.server.pings) >= 5 {
			w.released = waited
			sync.atomic_store(&w.server.release, true)
		}
	}, &watch)
	defer free(slow)
	testing.expectf(
		t,
		slow.error == .None && slow.status == 200 && string(slow.body[:slow.body_len]) == "idle-ok",
		"slow: error=%v reason=%s",
		slow.error,
		string(slow.reason[:slow.reason_len]),
	)
	fmt.eprintfln("released after %v; the lane's longest idle period %v; %d PINGs", watch.released, watch.longest, s.pings)
	testing.expectf(t, watch.released > watch.longest && watch.longest >= CLIENT_IDLE, "the response outlived the lane's idle period: released after %v, period %v", watch.released, watch.longest)
	testing.expectf(t, slow.handshakes == 1 && slow.requests == 1, "one connection carried the slow response: handshakes %d request %d", slow.handshakes, slow.requests)
	testing.expectf(t, s.pings >= 5, "only %d PINGs", s.pings)
	// The lane is reused unless it is near its idle timeout when the next
	// request picks it: quiet for the negotiated 400 ms less one PTO
	// (client_idle_stale), which a loaded host's PTO can make at once.
	lane := pool.slots[0].client
	quiet_ms := (transport_now_us() - lane.transport.idle.last_activity) / quic.MICROS
	pto_ms := quic.recovery_base_pto(&lane.transport.model) / quic.MICROS
	next, _ := idle_nb_exchange(pool, port, &roots, "/probe")
	defer free(next)
	testing.expectf(t, next.error == .None && next.status == 200, "next: error=%v", next.error)
	if next.requests == 2 {
		testing.expect_value(t, s.listener.admitted, 1)
	} else {
		fmt.eprintfln("the lane was retired near its idle timeout: quiet %d ms, PTO %d ms, negotiated %d ms", quiet_ms, pto_ms, slow.timing.negotiated_timeout_ms)
		testing.expectf(t, next.requests == 1 && s.listener.admitted == 2, "next: request %d of its connection, %d admitted", next.requests, s.listener.admitted)
	}
}

// What the stall tests below watch: the lane's idle period when the thread
// that drives it is held, and whether the hold is over.
Idle_Stall :: struct {
	server:  ^Idle_Server,
	held:    bool,
	period:  time.Duration,
	// How long the driving thread is held past the lane's idle period.
	past:    time.Duration,
}

// Holds the driving thread, once, past the lane's idle period: the first
// time the server's slow request is pending and acknowledged with nothing of
// the lane's in flight (and, unless the server freezes, a PING was queued
// for the lane), then lets the server answer. A freezing server stops at the
// hold, not at the request: a datagram the lane sent after its request is
// acknowledged first.
idle_stall_waiting :: proc(c: ^Client, data: rawptr) {
	w := cast(^Idle_Stall)data
	if w.held || !c.adopted || !sync.atomic_load(&w.server.slow) {
		return
	}
	// Nothing of the lane's in flight: no acknowledgement waits through the
	// hold, whose late arrival would be an RTT sample as long as the hold and
	// stretch the lane's idle period (three PTOs) far past it.
	if !c.request_acknowledged || c.transport.model.bytes_in_flight > 0 {
		return
	}
	if !w.server.freeze && sync.atomic_load(&w.server.pings) < 1 {
		return
	}
	timing := quic.timing_stats(&c.transport, transport_now_us())
	w.period = time.Duration(timing.effective_timeout_ms) * time.Millisecond
	w.held = true
	if w.server.freeze {
		sync.atomic_store(&w.server.frozen, true)
	}
	time.sleep(w.period + w.past)
	sync.atomic_store(&w.server.release, true)
}

// The thread that drives a lane is held 2 s past the lane's idle period while
// the server's PINGs arrive (the server keeps its end open meanwhile): the
// lane takes in what its socket holds before it judges its idle timer, as
// the server's connections do, so the PINGs keep it alive and the response
// arrives on it.
@(test)
h3_client_takes_queued_pings_before_its_idle_timer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	s := new(Idle_Server)
	defer free(s)
	s.ping_every = CLIENT_IDLE / 5
	s.keep_open = true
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
	assert(pool_init(pool, {nonblocking = true, max_lanes = 1, idle = {timeout = CLIENT_IDLE}}, context.allocator) == .None)
	w := Idle_Stall{server = s, past = 2 * time.Second}
	slow, _ := idle_nb_exchange(pool, port, &roots, "/slow", idle_stall_waiting, &w)
	defer free(slow)
	testing.expect(t, w.held, "the driving thread was held")
	testing.expectf(
		t,
		slow.error == .None && slow.status == 200 && string(slow.body[:slow.body_len]) == "idle-ok",
		"held %v past an idle period of %v with %d PINGs: error=%v reason=%s",
		w.past,
		w.period,
		sync.atomic_load(&s.pings),
		slow.error,
		string(slow.reason[:slow.reason_len]),
	)
	testing.expectf(t, slow.handshakes == 1, "one connection carried the response: %d handshakes", slow.handshakes)
}

// The same hold against a server that sends nothing once the hold began:
// nothing waits in the socket, and the lane's idle timer ends the exchange.
// The server pauses after each step, so the lane's datagrams that follow the
// request reach it after the handler ran.
@(test)
h3_client_idle_timer_ends_a_silent_server_after_a_held_thread :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	s := new(Idle_Server)
	defer free(s)
	s.freeze = true
	s.step_pause = 5 * time.Millisecond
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
	assert(pool_init(pool, {nonblocking = true, max_lanes = 1, idle = {timeout = CLIENT_IDLE}}, context.allocator) == .None)
	w := Idle_Stall{server = s, past = 2 * time.Second}
	slow, _ := idle_nb_exchange(pool, port, &roots, "/slow", idle_stall_waiting, &w)
	defer free(slow)
	testing.expect(t, w.held, "the driving thread was held")
	testing.expectf(t, slow.error == .Deadline && string(slow.reason[:slow.reason_len]) == "idle timeout", "error=%v reason=%s", slow.error, string(slow.reason[:slow.reason_len]))
}
