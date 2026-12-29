package http3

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
	release:    bool,
	ping_every: time.Duration,
	slow:       bool,
	pings:      int,
	calls:      int,
	freeze:     bool,
	frozen:     bool,
	step_pause: time.Duration,
	keep_open:  bool,
	idle:       time.Duration,
}

idle_server_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Idle_Server)user

	if r.target == "/slow" {
		if !s.slow {
			s.slow = true
			s.calls += 1
		}

		if !sync.atomic_load(&s.release) {
			return .Pending
		}
	} else {
		s.calls += 1
	}

	response^ = {
		status = .OK,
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
					p.transport.idle.local_ms = 0
					p.transport.idle.peer_ms = 0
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
		idle            = {timeout = s.idle if s.idle > 0 else CLIENT_IDLE},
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
	s.idle = E2E_OUT_OF_REACH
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
		idle = {timeout = 2 * E2E_OUT_OF_REACH},
	}
	first := idle_exchange(pool, port, &roots, "/probe")
	timing := first.timing
	testing.expectf(t, first.error == .None && first.status == .OK, "first: error=%v", first.error)
	testing.expectf(
		t,
		timing.negotiated_timeout_ms == u64(E2E_OUT_OF_REACH / time.Millisecond) &&
		timing.effective_timeout_ms >= 3 * timing.base_pto_ms &&
		timing.effective_timeout_ms >= i64(timing.negotiated_timeout_ms) &&
		timing.remaining_ms > 0,
		"first: timing %v",
		timing,
	)

	if first.error != .None {
		return
	}

	lane := pool.slots[0].client
	lane.transport.idle.peer_ms = u64(CLIENT_IDLE / time.Millisecond)
	period := quic.timing_stats(&lane.transport, transport_now_us()).effective_timeout_ms
	testing.expectf(t, period >= 400, "the lane's idle period is %d ms", period)
	time.sleep(time.Duration(period) * time.Millisecond + 300 * time.Millisecond)
	second := idle_exchange(pool, port, &roots, "/probe")
	testing.expectf(t, second.error == .None && second.status == .OK, "second: error=%v", second.error)
	testing.expectf(t, second.requests == 1, "second: request %d of its connection", second.requests)
	testing.expect_value(t, s.listener.admitted, 2)
	testing.expect_value(t, s.calls, 2)
}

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

Idle_Watch :: struct {
	server:  ^Idle_Server,
	adopted: bool,
	started: time.Tick,
	longest: time.Duration,
	released: time.Duration,
}

@(test)
h3_client_stays_alive_on_server_pings_past_the_idle_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	s := new(Idle_Server)
	defer free(s)
	s.ping_every = CLIENT_IDLE / 5
	s.idle = E2E_OUT_OF_REACH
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
	assert(pool_init(pool, {nonblocking = true, max_lanes = 1, idle = {timeout = E2E_OUT_OF_REACH}}, context.allocator) == .None)
	watch := Idle_Watch {
		server = s,
	}
	slow, _ := idle_nb_exchange(pool, port, &roots, "/slow", proc(c: ^Client, data: rawptr) {
		w := cast(^Idle_Watch)data
		if !c.adopted || sync.atomic_load(&w.server.release) {
			return
		}
		if !w.adopted {
			w.adopted = true
			w.started = time.tick_now()
			c.transport.idle.peer_ms = u64(CLIENT_IDLE / time.Millisecond)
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
		slow.error == .None && slow.status == .OK && string(slow.body[:slow.body_len]) == "idle-ok",
		"slow: error=%v reason=%s",
		slow.error,
		string(slow.reason[:slow.reason_len]),
	)
	fmt.eprintfln("released after %v; the lane's longest idle period %v; %d PINGs", watch.released, watch.longest, s.pings)
	testing.expectf(t, watch.released > watch.longest && watch.longest >= CLIENT_IDLE, "the response outlived the lane's idle period: released after %v, period %v", watch.released, watch.longest)
	testing.expectf(t, slow.handshakes == 1 && slow.requests == 1, "one connection carried the slow response: handshakes %d request %d", slow.handshakes, slow.requests)
	testing.expectf(t, s.pings >= 5, "only %d PINGs", s.pings)
	lane := pool.slots[0].client
	quiet_ms := (transport_now_us() - lane.transport.idle.last_activity) / quic.MICROS
	pto_ms := quic.recovery_base_pto(&lane.transport.model) / quic.MICROS
	next, _ := idle_nb_exchange(pool, port, &roots, "/probe")
	defer free(next)
	testing.expectf(t, next.error == .None && next.status == .OK, "next: error=%v", next.error)
	if next.requests == 2 {
		testing.expect_value(t, s.listener.admitted, 1)
	} else {
		fmt.eprintfln("the lane was retired near its idle timeout: quiet %d ms, PTO %d ms, negotiated %d ms", quiet_ms, pto_ms, slow.timing.negotiated_timeout_ms)
		testing.expectf(t, next.requests == 1 && s.listener.admitted == 2, "next: request %d of its connection, %d admitted", next.requests, s.listener.admitted)
	}
}

Idle_Stall :: struct {
	server:  ^Idle_Server,
	held:    bool,
	period:  time.Duration,
	past:    time.Duration,
	peer_ms: u64,
}

idle_stall_waiting :: proc(c: ^Client, data: rawptr) {
	w := cast(^Idle_Stall)data
	if w.held {
		c.transport.idle.peer_ms = w.peer_ms
		return
	}
	if !c.adopted || !sync.atomic_load(&w.server.slow) {
		return
	}
	if !c.request_acknowledged || c.transport.model.bytes_in_flight > 0 {
		return
	}
	if !w.server.freeze && sync.atomic_load(&w.server.pings) < 1 {
		return
	}
	w.peer_ms = c.transport.idle.peer_ms
	c.transport.idle.peer_ms = u64(CLIENT_IDLE / time.Millisecond)
	timing := quic.timing_stats(&c.transport, transport_now_us())
	w.period = time.Duration(timing.effective_timeout_ms) * time.Millisecond
	w.held = true
	if w.server.freeze {
		sync.atomic_store(&w.server.frozen, true)
	}
	time.sleep(w.period + w.past)
	sync.atomic_store(&w.server.release, true)
}

@(test)
h3_client_takes_queued_pings_before_its_idle_timer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	s := new(Idle_Server)
	defer free(s)
	s.ping_every = CLIENT_IDLE / 5
	s.keep_open = true
	s.idle = E2E_OUT_OF_REACH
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
	assert(pool_init(pool, {nonblocking = true, max_lanes = 1, idle = {timeout = E2E_OUT_OF_REACH}}, context.allocator) == .None)
	w := Idle_Stall{server = s, past = 2 * time.Second}
	slow, _ := idle_nb_exchange(pool, port, &roots, "/slow", idle_stall_waiting, &w)
	defer free(slow)
	testing.expect(t, w.held, "the driving thread was held")
	testing.expectf(
		t,
		slow.error == .None && slow.status == .OK && string(slow.body[:slow.body_len]) == "idle-ok",
		"held %v past an idle period of %v with %d PINGs: error=%v reason=%s",
		w.past,
		w.period,
		sync.atomic_load(&s.pings),
		slow.error,
		string(slow.reason[:slow.reason_len]),
	)
	testing.expectf(t, slow.handshakes == 1, "one connection carried the response: %d handshakes", slow.handshakes)
}

@(test)
h3_client_idle_timer_ends_a_silent_server_after_a_held_thread :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	s := new(Idle_Server)
	defer free(s)
	s.freeze = true
	s.step_pause = 5 * time.Millisecond
	s.idle = E2E_OUT_OF_REACH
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
	assert(pool_init(pool, {nonblocking = true, max_lanes = 1, idle = {timeout = E2E_OUT_OF_REACH}}, context.allocator) == .None)
	w := Idle_Stall{server = s, past = 2 * time.Second}
	slow, _ := idle_nb_exchange(pool, port, &roots, "/slow", idle_stall_waiting, &w)
	defer free(slow)
	testing.expect(t, w.held, "the driving thread was held")
	testing.expectf(t, slow.error == .Deadline && string(slow.reason[:slow.reason_len]) == "idle timeout", "error=%v reason=%s", slow.error, string(slow.reason[:slow.reason_len]))
}
