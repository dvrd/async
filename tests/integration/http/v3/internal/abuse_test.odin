package http3

// One client against the listener's shared resources: the connection table,
// the handshakes in it, a response and the handlers a connection starts
// (audit 080). Each test drives the listener on the test's thread or a worker
// and the client's transport by hand where it must misbehave.

import "shared:async/tls"
import "core:fmt"
import "core:mem"
import "core:net"
import "shared:async/quic"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Abuse_Server :: struct {
	listener: Server,
	stop:     bool,
	calls:    int,
	releases: int,
	// /slow-handler: the calls its handler took, and the time they ran.
	slow_calls: int,
	slow_ran:   time.Duration,
}

// /slow-handler's handler takes this long on each of its calls, and answers
// on the last.
ABUSE_SLOW_HANDLER :: 300 * time.Millisecond
ABUSE_SLOW_CALLS :: 10

abuse_big_body: [2 * 1024 * 1024]u8

// /big answers 2 MiB, /hold never answers, /slow-handler answers "ok" after
// ABUSE_SLOW_CALLS calls of ABUSE_SLOW_HANDLER each, anything else "ok".
abuse_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Abuse_Server)user
	if r.user_data == nil {
		sync.atomic_add(&s.calls, 1)
		r.user_data = rawptr(uintptr(1))
	}
	switch r.target {
	case "/big":
		response^ = {status = 200, body = abuse_big_body[:]}
	case "/200k":
		response^ = {status = 200, body = abuse_big_body[:200 * 1024]}
	case "/mid":
		response^ = {status = 200, body = abuse_big_body[:1024 * 1024]}
	case "/events":
		// Server-sent events: a response without end that opts out of the
		// minimum-rate rule.
		r.response_min_rate = -1
		response^ = {
			status = 200,
			stream = {next = proc(data: rawptr, destination: []u8) -> (int, Stream_Status) {
					return copy(destination, abuse_big_body[:256]), .Chunk
				}},
		}
	case "/hold":
		return .Pending
	case "/slow-handler":
		started := time.tick_now()
		time.sleep(ABUSE_SLOW_HANDLER)
		s.slow_ran += time.tick_since(started)
		s.slow_calls += 1
		if s.slow_calls < ABUSE_SLOW_CALLS {
			return .Pending
		}
		response^ = {status = 200, body = transmute([]u8)string("ok")}
	case:
		response^ = {status = 200, body = transmute([]u8)string("ok")}
	}
	return .Ready
}

abuse_release :: proc(user: rawptr, r: ^Server_Request) {
	s := cast(^Abuse_Server)user
	sync.atomic_add(&s.releases, 1)
}

abuse_worker :: proc(s: ^Abuse_Server) {
	for !sync.atomic_load(&s.stop) {
		listener_step(&s.listener)
		thread.yield()
	}
}

abuse_roots :: proc() -> ^tls.Cert_Pool {
	roots := new(tls.Cert_Pool)
	if added, roots_error := tls.cert_pool_parse(roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	return roots
}

abuse_roots_free :: proc(roots: ^tls.Cert_Pool) {
	tls.cert_pool_destroy(roots)
	free(roots)
}

abuse_request :: proc(pool: ^Pool, port: int, roots: ^tls.Cert_Pool, target: string = "/", budget := 8 * time.Second) -> (result: Client_Result) {
	pool_exchange_request(
		&result,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = target, authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), budget),
	)

	return result
}

abuse_client :: proc(pool: ^Pool) -> ^Client {
	for &slot in pool.slots {
		if slot.used && slot.client != nil {
			return slot.client
		}
	}
	return nil
}

// Opens a connection on pool with one request while a worker steps the
// listener, then takes the client's socket back for abuse_drive.
abuse_connect :: proc(t: ^testing.T, server: ^Abuse_Server, pool: ^Pool, port: int, roots: ^tls.Cert_Pool) -> ^Client {
	sync.atomic_store(&server.stop, false)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker)
	r := abuse_request(pool, port, roots)
	testing.expectf(t, r.error == .None && r.status == 200, "setup request: %v %d", r.error, r.status)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	c := abuse_client(pool)
	assert(c != nil)
	assert(net.set_blocking(c.socket, false) == nil)
	return c
}

// Drives an established client's transport by hand: takes what arrived,
// optionally queues a PING, sends what the transport has. Never reads streams.
abuse_drive :: proc(c: ^Client, ping: bool) {
	now := transport_now_us()
	buf: [4096]u8
	for {
		n, from, md, e := net.recv_udp_metadata(c.socket, buf[:])
		if e != nil || n <= 0 {
			break
		}
		_ = quic.ingest_from_ecn(&c.transport, now, from, buf[:n], md.ecn, md.ecn_valid)
	}
	if ping {
		_ = quic.queue_ping(&c.transport)
	}
	timer := quic.connection_timer(&c.transport, now)
	out: [1500]u8
	if timer.armed && timer.at <= now {
		n, _ := quic.connection_on_timeout(&c.transport, now, out[:1200])
		if n > 0 {
			_, _ = net.send_udp(c.socket, out[:n], application_destination(&c.transport, c.migration_ready, c.peer))
		}
	}
	for _ in 0 ..< 32 {
		n, to, e := application_pump(&c.transport, c.migration_ready, c.peer, now, out[:1200])
		if e != .None || n == 0 {
			break
		}
		_, _ = net.send_udp(c.socket, out[:n], to)
	}
}

// Writes GET target on stream id (static QPACK only) with FIN.
abuse_get :: proc(c: ^Client, id: u64, target: string) -> bool {
	block: [64]u8
	at := copy(block[:], []u8{0x00, 0x00, 0xd1, 0xd7, 0x51, u8(len(target))})
	at += copy(block[at:], target)
	at += copy(block[at:], []u8{0x50, 0x01, 'a'})
	frame: [80]u8
	frame[0] = 0x01
	frame[1] = u8(at)
	copy(frame[2:], block[:at])
	n, e := quic.write(&c.transport, id, frame[:2 + at], true)
	return e == .None && n == 2 + at
}

abuse_held :: proc(s: ^Server) -> int {
	held := 0
	for p in s.peers {
		if p != nil && p.adopted && !p.dead {
			held += 1
		}
	}
	return held
}

// Spoofable PING-only Initials, each for a connection of its own.
abuse_strangers :: proc(t: ^testing.T, sender: net.UDP_Socket, port, count: int, tag: u8) {
	for index in 0 ..< count {
		name: [8]u8
		id := transmute([]u8)fmt.bprintf(name[:], "abu%c%04d", tag, index)
		packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, u8(index)}, id)
		sent, error := net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
		assert(error == nil && sent == len(packet))
	}
}

abuse_retries :: proc(server: ^Server, sender: net.UDP_Socket) -> int {
	count := 0
	for {
		packet: [4096]u8
		n, error := listener_reply_recv(server, sender, packet[:])
		if error != nil || n <= 0 {
			return count
		}
		view, _, decoded := quic.packet_decode_v1(packet[:n], LIVE_SCID_LEN)
		if decoded == .None && view.kind == .Retry {
			count += 1
		}
	}
}

ABUSE_WAIT :: 5 * time.Second

Abuse_Delayed :: struct {
	at:   time.Time,
	to:   net.Endpoint,
	n:    int,
	data: [1500]u8,
}

// F2: a sender of spoofable PING-only Initials answers each new handshake of
// a real client with a table's worth of Initials of its own. The client sits
// behind a relay that adds 25 ms each way; the flood goes straight to the
// listener, which has its default configuration (no retry). The client
// completes: unvalidated handshakes past half the table are answered with a
// Retry, and a young handshake is not given up for an unproven newcomer.
@(test)
h3_initial_flood_does_not_evict_a_real_handshake :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = abuse_handler,
		on_request_user = server,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	listener_ep := net.Endpoint{net.IP4_Loopback, port}
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	sender := batch_test_socket()
	defer net.close(sender)
	relay := batch_test_socket()
	defer net.close(relay)
	relay_ep, _ := net.bound_endpoint(relay)

	Legit :: struct {
		port:   int,
		roots:  ^tls.Cert_Pool,
		result: Client_Result,
		done:   bool,
	}
	legit := new(Legit)
	defer free(legit)
	legit.port = relay_ep.port
	legit.roots = roots
	th := thread.create_and_start_with_poly_data(legit, proc(l: ^Legit) {
		pool := new(Pool)
		l.result = abuse_request(pool, l.port, l.roots, "/", 5 * time.Second)
		pool_close(pool)
		free(pool)
		sync.atomic_store(&l.done, true)
	})
	queue: [dynamic]^Abuse_Delayed
	defer {
		for d in queue {free(d)}
		delete(queue)
	}
	client_ep: net.Endpoint
	sent := 0
	seen: [dynamic]rawptr
	defer delete(seen)
	for !sync.atomic_load(&legit.done) {
		for {
			d := new(Abuse_Delayed)
			n, from, e := net.recv_udp(relay, d.data[:])
			if e != nil || n <= 0 {
				free(d)
				break
			}
			d.n = n
			d.at = time.time_add(time.now(), 25 * time.Millisecond)
			if from == listener_ep {
				d.to = client_ep
			} else {
				client_ep = from
				d.to = listener_ep
			}
			append(&queue, d)
		}
		for i := 0; i < len(queue); {
			d := queue[i]
			if time.diff(d.at, time.now()) >= 0 {
				_, _ = net.send_udp(relay, d.data[:d.n], d.to)
				free(d)
				ordered_remove(&queue, i)
				continue
			}
			i += 1
		}
		listener_step(&server.listener)
		for p in server.listener.peers {
			if p == nil || p.peer.port != relay_ep.port || p.validated || p.complete {
				continue
			}
			known := false
			for q in seen {
				if q == rawptr(p) {
					known = true
				}
			}
			if known {
				continue
			}
			append(&seen, rawptr(p))
			for _ in 0 ..< LISTENER_CONNECTIONS {
				name: [8]u8
				id := transmute([]u8)fmt.bprintf(name[:], "f%07d", sent)
				packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, u8(sent)}, id)
				_, _ = net.send_udp(sender, packet[:], listener_ep)
				sent += 1
			}
		}
		thread.yield()
	}
	thread.join(th)
	thread.destroy(th)
	testing.expectf(t, legit.result.error == .None && legit.result.status == 200, "the real client failed: %v", legit.result.error)
	testing.expect(t, sent >= LISTENER_CONNECTIONS, "the flood ran")
	testing.expect(t, abuse_retries(&server.listener, sender) > 0, "the flood was answered with Retry")
}

// F2 (i): with Retry off, a full table of handshakes younger than about one
// probe timeout is not cycled by unproven newcomers; an older one is given up.
@(test)
h3_young_handshake_is_not_displaced_by_an_unproven_newcomer :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	listener := new(Server)
	defer free(listener)
	listener.config = {
		endpoint          = {net.IP4_Loopback, 0},
		get_certificate       = h3_test_get_certificate,
		get_certificate_user = store,
		max_connections   = 4,
		handshake_timeout = 30 * time.Second,
		retry_above       = -1,
	}
	port, ok := listener_listen(listener)
	if !testing.expect(t, ok, "retry_above -1 turns the listener's own Retry off") {
		return
	}
	defer listener_close(listener)
	sender := batch_test_socket()
	defer net.close(sender)
	abuse_strangers(t, sender, port, 4, 'a')
	start := time.now()
	for listener.admitted < 4 && time.since(start) < ABUSE_WAIT {
		listener_step(listener)
		thread.yield()
	}
	testing.expect_value(t, listener.admitted, u64(4))
	filled := time.now()
	abuse_strangers(t, sender, port, 4, 'b')
	for time.since(filled) < 300 * time.Millisecond {
		listener_step(listener)
		thread.yield()
	}
	testing.expect_value(t, listener.evicted, u64(0))
	testing.expect_value(t, listener.admitted, u64(4))
	testing.expect_value(t, abuse_retries(listener, sender), 0)
	for time.since(filled) < LISTENER_EVICT_QUIET + 100 * time.Millisecond {
		listener_step(listener)
		thread.yield()
	}
	abuse_strangers(t, sender, port, 1, 'c')
	start = time.now()
	for listener.admitted < 5 && time.since(start) < ABUSE_WAIT {
		listener_step(listener)
		thread.yield()
	}
	testing.expect_value(t, listener.admitted, u64(5))
	testing.expect_value(t, listener.evicted, u64(1))
}

// F2 (ii): without retry, the listener answers Initials with a Retry of its
// own once unvalidated handshakes hold more than half its table.
@(test)
h3_server_challenges_under_pressure_without_retry :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	listener := new(Server)
	defer free(listener)
	listener.config = {
		endpoint          = {net.IP4_Loopback, 0},
		get_certificate       = h3_test_get_certificate,
		get_certificate_user = store,
		max_connections   = 4,
		handshake_timeout = 30 * time.Second,
	}
	port, ok := listener_listen(listener)
	assert(ok)
	defer listener_close(listener)
	sender := batch_test_socket()
	defer net.close(sender)
	// Two handshakes are half the table: the third is still admitted, and
	// with three of four held unvalidated the fourth is challenged.
	abuse_strangers(t, sender, port, 4, 'd')
	start := time.now()
	retries := 0
	for (listener.admitted < 3 || retries < 1) && time.since(start) < ABUSE_WAIT {
		listener_step(listener)
		retries += abuse_retries(listener, sender)
		thread.yield()
	}
	testing.expect_value(t, listener.admitted, u64(3))
	testing.expect_value(t, retries, 1)
	testing.expect_value(t, listener.evicted, u64(0))
}

Abuse_Newcomer :: struct {
	port:   int,
	roots:  ^tls.Cert_Pool,
	budget: time.Duration,
	result: Client_Result,
	took:   time.Duration,
	done:   bool,
}

abuse_newcomer :: proc(n: ^Abuse_Newcomer) {
	pool := new(Pool)
	started := time.now()
	n.result = abuse_request(pool, n.port, n.roots, "/", n.budget)
	n.took = time.since(started)
	pool_close(pool)
	free(pool)
	sync.atomic_store(&n.done, true)
}

// Steps the listener on this thread and drives every held client by hand,
// with a PING from each every 500 ms, for d or until done is set.
abuse_ping_for :: proc(server: ^Abuse_Server, clients: []^Client, d: time.Duration, done: ^bool = nil) {
	start := time.now()
	last := time.Time{}
	for time.since(start) < d {
		if done != nil && sync.atomic_load(done) {
			return
		}
		listener_step(&server.listener)
		ping := time.since(last) >= 500 * time.Millisecond
		if ping {
			last = time.now()
		}
		for c in clients {
			abuse_drive(c, ping)
		}
		thread.yield()
	}
}

// F1 (b): connections that make no request are closed once
// request_idle_timeout (here the idle timeout, 2 s) passes, however many
// PINGs keep QUIC's idle timer from firing.
@(test)
h3_quiet_connections_close_though_pings_arrive :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	HELD :: 4
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = abuse_handler,
		on_request_user = server,
		max_connections = HELD,
		idle            = {timeout = 2 * time.Second},
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pools: [HELD]^Pool
	clients: [HELD]^Client
	for i in 0 ..< HELD {
		pools[i] = new(Pool)
		clients[i] = abuse_connect(t, server, pools[i], port, roots)
	}
	defer for pool in pools {
		pool_close(pool)
		free(pool)
	}
	testing.expect_value(t, server.listener.admitted, u64(HELD))
	// PINGs until every connection is gone. The last one made its request
	// just before start: it is closed once the 2 s limit passed (GOAWAY, then
	// the close once acknowledged), and at twice the limit at the latest.
	start := time.now()
	for abuse_held(&server.listener) > 0 && time.since(start) < E2E_EXCHANGE_WAIT {
		abuse_ping_for(server, clients[:], 50 * time.Millisecond)
	}
	took := time.since(start)
	testing.expect_value(t, abuse_held(&server.listener), 0)
	// Not before the limit. How long after it depends on when the listener's
	// thread runs; without the limit the PINGs would hold the connection
	// until the loop's hang guard, which the count above catches.
	testing.expectf(t, took >= 1800 * time.Millisecond, "the last connection closed after %v, before the limit", took)
	testing.expect_value(t, listener_occupied(&server.listener), 0)
}

// F1 (a): a full table of connections that make no request, kept alive with
// PINGs, gives up the quietest one to a newcomer, long before
// request_idle_timeout (10 s here).
@(test)
h3_full_table_gives_up_a_quiet_connection_for_a_new_client :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	HELD :: 4
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = abuse_handler,
		on_request_user = server,
		max_connections = HELD,
		idle            = {timeout = 10 * time.Second},
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pools: [HELD]^Pool
	clients: [HELD]^Client
	for i in 0 ..< HELD {
		pools[i] = new(Pool)
		clients[i] = abuse_connect(t, server, pools[i], port, roots)
	}
	defer for pool in pools {
		pool_close(pool)
		free(pool)
	}
	newcomer := new(Abuse_Newcomer)
	defer free(newcomer)
	newcomer^ = {
		port   = port,
		roots  = roots,
		budget = E2E_EXCHANGE_WAIT,
	}
	th := thread.create_and_start_with_poly_data(newcomer, abuse_newcomer)
	abuse_ping_for(server, clients[:], E2E_EXCHANGE_WAIT, &newcomer.done)
	thread.join(th)
	thread.destroy(th)
	testing.expectf(
		t,
		newcomer.result.error == .None && newcomer.result.status == 200,
		"the newcomer was shut out: %v after %v",
		newcomer.result.error,
		newcomer.took,
	)
	testing.expect_value(t, server.listener.evicted_idle, u64(1))
}

// A connection with a request in flight is never given up for a newcomer:
// with every slot held by one, the newcomer is refused.
@(test)
h3_connection_with_a_request_in_flight_is_not_given_up :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	HELD :: 2
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = abuse_handler,
		on_request_user = server,
		max_connections = HELD,
		idle            = {timeout = 10 * time.Second},
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pools: [HELD]^Pool
	clients: [HELD]^Client
	for i in 0 ..< HELD {
		pools[i] = new(Pool)
		clients[i] = abuse_connect(t, server, pools[i], port, roots)
	}
	defer for pool in pools {
		pool_close(pool)
		free(pool)
	}
	for c in clients {
		testing.expect(t, abuse_get(c, 4, "/hold"))
	}
	start := time.now()
	for sync.atomic_load(&server.calls) < 2 * HELD && time.since(start) < ABUSE_WAIT {
		listener_step(&server.listener)
		for c in clients {
			abuse_drive(c, false)
		}
		thread.yield()
	}
	testing.expect_value(t, sync.atomic_load(&server.calls), 2 * HELD)
	newcomer := new(Abuse_Newcomer)
	defer free(newcomer)
	newcomer^ = {
		port   = port,
		roots  = roots,
		budget = 2 * time.Second,
	}
	th := thread.create_and_start_with_poly_data(newcomer, abuse_newcomer)
	abuse_ping_for(server, clients[:], 4 * time.Second, &newcomer.done)
	thread.join(th)
	thread.destroy(th)
	testing.expect(t, newcomer.result.error != .None, "the newcomer took a busy connection's slot")
	testing.expect_value(t, server.listener.evicted_idle, u64(0))
	testing.expect_value(t, abuse_held(&server.listener), HELD)
}

// A connection that makes a request now and then, less than the no-request
// limit apart, stays open: one connection serves them all. The idle timeout
// is well above the limit: with both at 3 s, a host that held either side
// for a second raised the client's PTO (RFC 9002 section 6.2.1) toward the
// timeout, and the client rightly took the lane for one its peer may drop
// (client_idle_stale) and opened another.
@(test)
h3_connection_with_periodic_requests_stays_open :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = abuse_handler,
		on_request_user      = server,
		idle                 = {timeout = 10 * time.Second},
		request_idle_timeout = 3 * time.Second,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker)
	pool := new(Pool)
	defer free(pool)
	for index in 0 ..< 10 {
		r := abuse_request(pool, port, roots)
		if !testing.expectf(t, r.error == .None && r.status == 200, "request %d: %v", index, r.error) {
			break
		}
		time.sleep(600 * time.Millisecond)
	}
	pool_close(pool)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, server.listener.admitted, u64(1))
}

// The request's slot on its connection: held (not released) or gone.
abuse_slot_held :: proc(s: ^Server, id: u64) -> (held, alive: bool) {
	for c in s.peers {
		p := live_of(c)

		if p == nil || !p.adopted || p.dead {
			continue
		}
		alive = true
		for slot_at in 0 ..< LIVE_STREAMS {
			slot := live_slot_at(p, slot_at) or_continue
			if slot.used && slot.id == id && !slot.released {
				held = true
			}
		}
	}
	return
}

// Sends GET target on stream 4 of an established connection whose client
// never reads it, PINGs every 500 ms for d, and reports whether the request
// still holds its slot.
abuse_unread :: proc(t: ^testing.T, config: Live_Config, target: string, d: time.Duration) -> (held, alive: bool, calls, releases: int) {
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = config
	server.listener.config.on_request = abuse_handler
	server.listener.config.on_request_user = server
	server.listener.config.on_request_release = abuse_release
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)
	testing.expect(t, abuse_get(c, 4, target))
	clients := [1]^Client{c}
	abuse_ping_for(server, clients[:], d)
	held, alive = abuse_slot_held(&server.listener, 4)
	return held, alive, sync.atomic_load(&server.calls), sync.atomic_load(&server.releases)
}

// F3: a client that never reads its response and keeps the connection alive
// with PINGs held the stream, its buffers and the handler's body past every
// timeout. Now the minimum-rate rule resets it once measured for the grace.
@(test)
h3_unread_response_is_reset_by_the_rate_rule :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	config := Live_Config {
		endpoint            = {net.IP4_Loopback, 0},
		get_certificate         = h3_test_get_certificate,
		get_certificate_user = store,
		idle                = {timeout = 10 * time.Second},
		request_timeout     = 2 * time.Second,
		response_rate_grace = 2 * time.Second,
		// The connection has no request left once the stream is reset: keep
		// it, to see that only the stream ended.
		request_idle_timeout = -1,
	}
	held, alive, calls, releases := abuse_unread(t, config, "/big", 8 * time.Second)
	testing.expect(t, !held, "the unread response still holds its slot")
	testing.expect(t, alive, "only the stream is reset; the connection stays")
	testing.expect_value(t, calls, 2)
	testing.expect_value(t, releases, calls)
}

// A response that opts out of the rule (Server_Request.response_min_rate
// negative), such as server-sent events, is not reset however slowly its
// client reads.
@(test)
h3_streaming_response_with_the_opt_out_survives :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	config := Live_Config {
		endpoint            = {net.IP4_Loopback, 0},
		get_certificate         = h3_test_get_certificate,
		get_certificate_user = store,
		idle                = {timeout = 2 * time.Second},
		response_rate_grace = time.Second,
	}
	held, alive, _, _ := abuse_unread(t, config, "/events", 4 * time.Second)
	testing.expect(t, held && alive, "the opted-out stream was reset")
}

// Accepts response octets at rate octets a second.
Abuse_Slow_Sink :: struct {
	start:    time.Time,
	rate:     int,
	accepted: int,
}

abuse_slow_write :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, Body_Status) {
	s := cast(^Abuse_Slow_Sink)data
	if final {
		return 0, .Ready
	}
	if s.start == {} {
		s.start = time.now()
	}
	allowed := int(time.duration_seconds(time.since(s.start)) * f64(s.rate)) - s.accepted
	n := clamp(allowed, 0, len(chunk))
	s.accepted += n
	if n < len(chunk) {
		return n, .Pending
	}
	return n, .Ready
}

// A client that reads slowly but steadily, above the minimum rate, gets the
// whole response. The minimum rate is low (1 KiB/s), so that the steady
// reader stays above it on any host: at 50 KiB/s a reader asking for
// 300 KiB/s was held under it by a host at load 430-614 (67 KiB in its first
// seconds) and rightly reset. The MiB is more than the receive window, so the
// server sends it at the reader's pace and the rate rule applies throughout.
// The reader below the rate asks for 256 octets a second, at which the
// response would take more than an hour.
@(test)
h3_slow_but_steady_download_completes :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint            = {net.IP4_Loopback, 0},
		get_certificate         = h3_test_get_certificate,
		get_certificate_user = store,
		on_request          = abuse_handler,
		on_request_user     = server,
		response_min_rate   = 1024,
		// Not under test here: a reader the host pauses for longer than the
		// grace loses its banked credit (h3_fast_then_stalled_reader_is_reset_within_a_grace),
		// and a 1 s grace was outlasted at load 280-311.
		response_rate_grace = 10 * time.Second,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker)
	pool := new(Pool)
	defer free(pool)
	slow := Abuse_Slow_Sink {
		rate = 300 * 1024,
	}
	sink := Body_Sink {
		data  = &slow,
		write = abuse_slow_write,
	}
	r: Client_Result
	pool_exchange_request(
		&r,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/mid", authority = "synthetic.invalid", body_sink = &sink},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expectf(t, r.error == .None && r.status == 200, "the slow download failed: %v", r.error)
	testing.expect_value(t, slow.accepted, 1024 * 1024)
	pool_close(pool)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)

	// The same download read below the minimum rate is reset, by a listener
	// of its own. Once the client's window is sent the server waits on it
	// and nothing crosses the connection, so the reset must come before
	// either side's idle timeout. It is due once the account was charged
	// its banked credit (up to a grace) and a grace, and a host that steps
	// the server late is charged at most a tick a step (live_response_rate),
	// so the reset comes later than that in wall time. With the steady
	// reader's 10 s grace, up to 20 s charged against the default 30 s idle
	// timeout was outlasted under load: the client gave up on an idle
	// connection (Deadline after 34 s). Here the grace is 2 s, at most 4 s
	// charged, and both idle timeouts are 120 s: a stalled host only delays
	// the reset.
	slow_server := new(Abuse_Server)
	defer free(slow_server)
	slow_server.listener.config = server.listener.config
	slow_server.listener.config.on_request_user = slow_server
	slow_server.listener.config.response_rate_grace = 2 * time.Second
	slow_server.listener.config.idle = {timeout = 120 * time.Second}
	slow_port, slow_ok := listener_listen(&slow_server.listener)
	assert(slow_ok)
	defer listener_close(&slow_server.listener)
	slow_worker := thread.create_and_start_with_poly_data(slow_server, abuse_worker)
	slower_pool := new(Pool)
	defer free(slower_pool)
	assert(pool_init(slower_pool, {idle = {timeout = 120 * time.Second}}, context.allocator) == .None)
	slower := Abuse_Slow_Sink {
		rate = 256,
	}
	sink.data = &slower
	started := time.now()
	cut: Client_Result
	pool_exchange_request(
		&cut,
		slower_pool,
		{net.IP4_Loopback, slow_port},
		"synthetic.invalid",
		{method = "GET", target = "/mid", authority = "synthetic.invalid", body_sink = &sink},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	pool_close(slower_pool)
	sync.atomic_store(&slow_server.stop, true)
	thread.join(slow_worker)
	thread.destroy(slow_worker)
	took := time.since(started)
	// Before the client's own deadline: the server reset it.
	testing.expectf(t, cut.error == .Peer_Reset, "a download below the minimum rate: %v after %v", cut.error, took)
	testing.expect(t, slower.accepted < 1024 * 1024)
}

// Steps the listener as abuse_worker does, but once at holds for hold: the
// listener's thread does not run, as when the host does not schedule it.
Abuse_Held :: struct {
	server:   ^Abuse_Server,
	at, hold: time.Duration,
}

abuse_held_worker :: proc(h: ^Abuse_Held) {
	began := time.tick_now()
	held := false
	for !sync.atomic_load(&h.server.stop) {
		if !held && time.tick_since(began) >= h.at {
			held = true
			time.sleep(h.hold)
		}
		listener_step(&h.server.listener)
		thread.yield()
	}
}

// Accepts response octets at rate octets a second until until has passed
// since the first octet, and every octet offered after it.
Abuse_Paced_Sink :: struct {
	slow:  Abuse_Slow_Sink,
	until: time.Duration,
}

abuse_paced_write :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, Body_Status) {
	s := cast(^Abuse_Paced_Sink)data
	if !final && s.slow.start != {} && time.since(s.slow.start) >= s.until {
		s.slow.accepted += len(chunk)
		return len(chunk), .Ready
	}
	return abuse_slow_write(&s.slow, chunk, final)
}

// The rule of the test below: the client's stream window
// (RECEIVE_STREAM_WINDOW, 256 KiB) holds the server back from the start, and
// a reader at twice the rate banks credit. The rate is a quarter of what
// the test once asked: a reader asking for 512 KiB a second against
// 256 KiB took 427 KiB in its first 1.5 s at load 250, barely above the
// rate, and the one tick the hold is charged then reset it, rightly. The
// hold is long enough that a rule charging it whole still fails: on the
// first pass after it the window the reader emptied meanwhile pays
// 256 KiB / ABUSE_HELD_RATE (4 s) and the banked credit at most the grace
// (2 s), so a 10 s charge leaves 4 s, past the 2 s grace.
ABUSE_HELD_RATE :: 64 * 1024
ABUSE_HELD_GRACE :: 2 * time.Second
ABUSE_HELD_HOLD :: 10 * time.Second

@(test)
h3_response_rate_spares_a_reader_while_the_listener_is_held :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = abuse_handler,
		on_request_user      = server,
		response_min_rate    = ABUSE_HELD_RATE,
		response_rate_grace  = ABUSE_HELD_GRACE,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	held := Abuse_Held {
		server = server,
		at     = 1500 * time.Millisecond,
		hold   = ABUSE_HELD_HOLD,
	}
	worker := thread.create_and_start_with_poly_data(&held, abuse_held_worker)
	pool := new(Pool)
	defer free(pool)
	reader := Abuse_Paced_Sink {
		slow = {rate = 2 * ABUSE_HELD_RATE},
		until = held.at + held.hold + 2 * ABUSE_HELD_GRACE,
	}
	sink := Body_Sink {
		data  = &reader,
		write = abuse_paced_write,
	}
	r: Client_Result
	pool_exchange_request(
		&r,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/big", authority = "synthetic.invalid", body_sink = &sink},
		roots.roots[:roots.count],
		time.time_add(time.now(), 60 * time.Second),
	)
	pool_close(pool)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	testing.expectf(t, r.error == .None && r.status == 200, "the reader at twice the rate failed: %v after %d octets", r.error, reader.slow.accepted)
	testing.expect_value(t, reader.slow.accepted, 2 * 1024 * 1024)
}

// F4: Rapid Reset on one connection: open a request, wait until its handler
// started, reset and stop it, open the next. A reset frees the stream at once
// and the transport raises MAX_STREAMS, so handler starts had no bound (8427
// in 3 s). The glitch budget now closes the connection once its burst and
// refill are spent. The budget here refills one token a second: the default
// 50 a second is spent in 20 s only by an attack faster than 60 resets a
// second, and this test attacks at some 85 a second at load 100 and slower
// under more: whether the budget is spent must not depend on how fast the
// test can attack.
RAPID_RESET_BURST :: 20
RAPID_RESET_REFILL :: 1
@(test)
h3_rapid_reset_exhausts_the_glitch_budget :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint           = {net.IP4_Loopback, 0},
		get_certificate        = h3_test_get_certificate,
		get_certificate_user = store,
		on_request         = abuse_handler,
		on_request_user    = server,
		on_request_release = abuse_release,
		unproductive_frames = RAPID_RESET_BURST,
		unproductive_refill = RAPID_RESET_REFILL,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)
	sync.atomic_store(&server.calls, 0)
	sync.atomic_store(&server.releases, 0)
	next: u64 = 4
	opened := 0
	start := time.now()
	scratch: [256]u8
	// Until the listener closes the connection. SPAN is a hang guard: an
	// attack of even two resets a second spends this budget in some 20 s.
	SPAN :: 50 * time.Second
	for time.since(start) < SPAN && abuse_held(&server.listener) > 0 {
		if abuse_get(c, next, "/hold") {
			id := next
			next += 4
			opened += 1
			before := sync.atomic_load(&server.calls)
			for spin := 0; spin < 200 && sync.atomic_load(&server.calls) == before; spin += 1 {
				abuse_drive(c, false)
				listener_step(&server.listener)
			}
			_ = quic.reset_stream_with_error(&c.transport, id, u64(Error_Code.H3_Request_Cancelled))
			_ = quic.stop_sending_with_error(&c.transport, id, u64(Error_Code.H3_Request_Cancelled))
		}
		abuse_drive(c, false)
		listener_step(&server.listener)
		for id: u64 = 4; id < next; id += 4 {
			_, _, _ = quic.read(&c.transport, id, scratch[:])
		}
	}
	calls := sync.atomic_load(&server.calls)
	took := time.since(start)
	// The burst, the refill over the time taken, and the requests in flight.
	bound := RAPID_RESET_BURST + RAPID_RESET_REFILL * (int(time.duration_seconds(took)) + 1) + int(SERVER_REQUEST_STREAM_LIMIT)
	testing.expectf(t, calls <= bound, "%d handlers started in %v on one connection (opened %d)", calls, took, opened)
	testing.expect_value(t, abuse_held(&server.listener), 0)
	testing.expect_value(t, sync.atomic_load(&server.releases), calls)
}

// Review: a connection that makes a quick request every 900 ms keeps its
// connection under a 1.5 s no-request limit.
@(test)
h3_quick_requests_refresh_the_quiet_clock :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate          = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = abuse_handler,
		on_request_user      = server,
		idle                 = {timeout = 10 * time.Second},
		request_idle_timeout = 1500 * time.Millisecond,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker)
	pool := new(Pool)
	defer free(pool)
	for index in 0 ..< 8 {
		r := abuse_request(pool, port, roots)
		if !testing.expectf(t, r.error == .None && r.status == 200, "request %d: %v", index, r.error) {
			break
		}
		time.sleep(900 * time.Millisecond)
	}
	pool_close(pool)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, server.listener.admitted, u64(1))
}

// A request that waits in the server's socket while the server is not
// scheduled is taken in before the no-request limit is judged: the
// connection stays. The server is held 2.5 s, past the 1.5 s limit, while the
// client's third request waits. Before, the limit was judged on the first
// datagram the server took after the hold, with the request still queued
// behind it ("quiet 3184 ms, in flight false"): GOAWAY went out, and the
// client opened a second connection for its next request. A loaded host
// did the same in full runs (h3_quick_requests_refresh_the_quiet_clock,
// h3_connection_with_periodic_requests_stays_open).
@(test)
h3_quiet_clock_waits_for_a_request_held_in_the_socket :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = abuse_handler,
		on_request_user      = server,
		idle                 = {timeout = 10 * time.Second},
		request_idle_timeout = 1500 * time.Millisecond,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	held := Abuse_Held {
		server = server,
		at     = 1200 * time.Millisecond,
		hold   = 2500 * time.Millisecond,
	}
	worker := thread.create_and_start_with_poly_data(&held, abuse_held_worker)
	pool := new(Pool)
	defer free(pool)

	for index in 0 ..< 4 {
		r := abuse_request(pool, port, roots)
		if !testing.expectf(t, r.error == .None && r.status == 200, "request %d: %v", index, r.error) {
			break
		}
		time.sleep(900 * time.Millisecond)
	}

	pool_close(pool)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, server.listener.admitted, u64(1))
}

// Review (F2): an Initial whose token the listener cannot open (a NEW_TOKEN
// token of other software, a Retry token of an earlier process) is taken as
// one without a token (RFC 9000 section 8.1.3): an idle listener admits it,
// in every Retry mode. Before, it was dropped in silence.
@(test)
h3_foreign_token_is_taken_as_no_token :: proc(t: ^testing.T) {
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	Mode :: struct {
		retry_above: int,
		retry:       ^quic.Retry_Tokens,
	}
	for mode in ([]Mode{{0, nil}, {-1, nil}, {8, &tokens}}) {
		store := retry_test_store(t)
		listener := new(Server)
		listener.config = {
			endpoint          = {net.IP4_Loopback, 0},
			get_certificate       = h3_test_get_certificate,
			get_certificate_user = store,
			max_connections   = 8,
			handshake_timeout = 30 * time.Second,
			retry_above       = mode.retry_above,
			retry             = mode.retry,
		}
		port, ok := listener_listen(listener)
		assert(ok)
		sender := batch_test_socket()
		token: [40]u8
		for i in 0 ..< len(token) {token[i] = u8(i * 7)}
		for _ in 0 ..< 3 {
			id := transmute([]u8)string("abuforgn")
			packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, 8}, id, false, token[:])
			_, _ = net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
			start := time.now()
			for time.since(start) < 300 * time.Millisecond && listener.admitted == 0 {
				listener_step(listener)
				thread.yield()
			}
		}
		testing.expectf(t, listener.admitted == 1, "%v: a foreign token shut the client out (admitted %d)", mode, listener.admitted)
		net.close(sender)
		listener_close(listener)
		free(listener)
		tls.certificate_destroy(store)
	}
}

// Under pressure a foreign token is answered with a fresh Retry, as an
// Initial without one would be.
@(test)
h3_foreign_token_under_pressure_gets_a_fresh_retry :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	listener := new(Server)
	defer free(listener)
	listener.config = {
		endpoint          = {net.IP4_Loopback, 0},
		get_certificate       = h3_test_get_certificate,
		get_certificate_user = store,
		max_connections   = 4,
		handshake_timeout = 30 * time.Second,
	}
	port, ok := listener_listen(listener)
	assert(ok)
	defer listener_close(listener)
	sender := batch_test_socket()
	defer net.close(sender)
	// Three unvalidated handshakes of four slots: the listener is pressed.
	abuse_strangers(t, sender, port, 3, 'p')
	start := time.now()
	for listener.admitted < 3 && time.since(start) < ABUSE_WAIT {
		listener_step(listener)
		thread.yield()
	}
	_ = abuse_retries(listener, sender)
	token: [40]u8
	for i in 0 ..< len(token) {token[i] = u8(i * 5)}
	id := transmute([]u8)string("abuprssd")
	packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, 8}, id, false, token[:])
	_, _ = net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
	retries := 0
	start = time.now()
	for retries == 0 && time.since(start) < ABUSE_WAIT {
		listener_step(listener)
		retries += abuse_retries(listener, sender)
		thread.yield()
	}
	testing.expect_value(t, retries, 1)
	testing.expect_value(t, listener.admitted, u64(3))
}

// Sends what the client's transport has.
abuse_flush :: proc(c: ^Client) {
	out: [1500]u8
	for _ in 0 ..< 8 {
		n, to, e := application_pump(&c.transport, c.migration_ready, c.peer, transport_now(), out[:1200])
		if e != .None || n == 0 {
			break
		}
		_, _ = net.send_udp(c.socket, out[:n], to)
	}
}

// Review (F1): a full table does not give up a connection whose response is
// still in the transport (its FIN taken, its slot released, its octets not
// acknowledged): the client that stopped reading gets its whole response
// once it reads again.
@(test)
h3_eviction_spares_a_response_in_transit :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = abuse_handler,
		on_request_user = server,
		max_connections = 1,
		idle            = {timeout = 10 * time.Second},
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)
	// 200 KiB, within one stream window: the transport takes it whole.
	testing.expect(t, abuse_get(c, 4, "/200k"))
	abuse_flush(c)
	start := time.now()
	for time.since(start) < 300 * time.Millisecond {
		listener_step(&server.listener)
		thread.yield()
	}
	p := live_of(server.listener.peers[0])
	testing.expect(t, p != nil && live_requests_in_flight(p), "the response in the transport is in flight")
	newcomer := new(Abuse_Newcomer)
	defer free(newcomer)
	newcomer^ = {
		port   = port,
		roots  = roots,
		budget = 2 * time.Second,
	}
	th := thread.create_and_start_with_poly_data(newcomer, abuse_newcomer)
	for !sync.atomic_load(&newcomer.done) {
		listener_step(&server.listener)
		thread.yield()
	}
	thread.join(th)
	thread.destroy(th)
	testing.expect_value(t, server.listener.evicted_idle, u64(0))
	// The silent client reads what reached it, and the rest.
	got := 0
	fin := false
	buf: [4096]u8
	scratch: [65536]u8
	start = time.now()
	for !fin && time.since(start) < 5 * time.Second {
		listener_step(&server.listener)
		for {
			m, from, md, e := net.recv_udp_metadata(c.socket, buf[:])
			if e != nil || m <= 0 {
				break
			}
			_ = quic.ingest_from_ecn(&c.transport, transport_now_us(), from, buf[:m], md.ecn, md.ecn_valid)
		}
		for {
			k, f, e := quic.read(&c.transport, 4, scratch[:])
			got += k
			if f {
				fin = true
			}
			if e != .None || k == 0 {
				break
			}
		}
		abuse_flush(c)
		thread.yield()
	}
	testing.expectf(t, fin && got > 200 * 1024, "the response in transit was cut: %d octets, fin %v", got, fin)
}

// Accepts response octets until limit, then none.
Abuse_Stall_Sink :: struct {
	limit, accepted: int,
}

abuse_stall_write :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, Body_Status) {
	s := cast(^Abuse_Stall_Sink)data
	if final {
		return 0, .Ready
	}
	n := clamp(s.limit - s.accepted, 0, len(chunk))
	s.accepted += n
	if n < len(chunk) {
		return n, .Pending
	}
	return n, .Ready
}

// Review (F3): a client that read fast and then stopped had banked credit for
// as long as its early octets covered at the rate. Credit is banked for one
// grace period at most: it is reset soon after. The minimum rate is low
// (1 KiB/s) and the fast phase short (64 KiB), so that the fast phase is fast
// on any host: at 50 KiB/s a reader at load 430-614 fell under the rate
// before its first MiB and was rightly reset then. Banked whole, the 64 KiB
// would hold the stalled reader for 64 s; the reset comes a grace period
// after the stall, and the request's 40 s deadline tells the two apart.
@(test)
h3_fast_then_stalled_reader_is_reset_within_a_grace :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint            = {net.IP4_Loopback, 0},
		get_certificate         = h3_test_get_certificate,
		get_certificate_user = store,
		on_request          = abuse_handler,
		on_request_user     = server,
		idle                = {timeout = 30 * time.Second},
		response_min_rate   = 1024,
		response_rate_grace = time.Second,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker)
	pool := new(Pool)
	defer free(pool)
	stall := Abuse_Stall_Sink {
		limit = 64 * 1024,
	}
	sink := Body_Sink {
		data  = &stall,
		write = abuse_stall_write,
	}
	started := time.now()
	r: Client_Result
	pool_exchange_request(
		&r,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/big", authority = "synthetic.invalid", body_sink = &sink},
		roots.roots[:roots.count],
		time.time_add(time.now(), 40 * time.Second),
	)
	took := time.since(started)
	pool_close(pool)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, stall.accepted, 64 * 1024)
	testing.expectf(t, r.error != .None && r.error != .Deadline, "the stalled reader: %v after %v, want a reset well before 40 s", r.error, took)
}

// Review (F1): request octets the transport took in this receive turn, not
// yet given a slot, keep the connection off the eviction list; a connection
// that is given up hears GOAWAY first.
@(test)
h3_unread_request_is_in_flight_and_eviction_sends_goaway :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = abuse_handler,
		on_request_user = server,
		max_connections = 1,
		idle            = {timeout = 10 * time.Second},
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)
	p := live_of(server.listener.peers[0])
	assert(p != nil && p.adopted)
	// The setup request is done once its response is acknowledged.
	start := time.now()
	for live_requests_in_flight(p) && time.since(start) < ABUSE_WAIT {
		listener_step(&server.listener)
		abuse_drive(c, false)
		thread.yield()
	}
	testing.expect(t, !live_requests_in_flight(p))
	testing.expect_value(t, listener_evict_candidate(&server.listener, true), 0)
	// The request reaches the server's transport, as within a receive turn,
	// before the listener gives it a slot.
	testing.expect(t, abuse_get(c, 4, "/"))
	out: [1500]u8
	n, _, e := application_pump(&c.transport, c.migration_ready, c.peer, transport_now(), out[:1200])
	assert(e == .None && n > 0)
	testing.expect_value(t, quic.ingest_from_ecn(&p.transport, transport_now_us(), p.peer, out[:n], .Not_ECT, false), quic.Connection_Error.None)
	testing.expect(t, live_requests_in_flight(p), "unread request octets are in flight")
	testing.expect_value(t, listener_evict_candidate(&server.listener, true), -1)
	// Once answered and acknowledged it is quiet again; a newcomer takes its
	// slot, and the client hears GOAWAY before the close.
	start = time.now()
	for live_requests_in_flight(p) && time.since(start) < ABUSE_WAIT {
		listener_step(&server.listener)
		abuse_drive(c, false)
		scratch: [256]u8
		_, _, _ = quic.read(&c.transport, 4, scratch[:])
		thread.yield()
	}
	testing.expect(t, !live_requests_in_flight(p))
	newcomer := new(Abuse_Newcomer)
	defer free(newcomer)
	newcomer^ = {
		port   = port,
		roots  = roots,
		budget = E2E_EXCHANGE_WAIT,
	}
	th := thread.create_and_start_with_poly_data(newcomer, abuse_newcomer)
	for !sync.atomic_load(&newcomer.done) {
		listener_step(&server.listener)
		thread.yield()
	}
	thread.join(th)
	thread.destroy(th)
	testing.expect(t, newcomer.result.error == .None, "the newcomer was refused")
	testing.expect_value(t, server.listener.evicted_idle, u64(1))
	// The server's control stream (3): what the client had not read yet is
	// the GOAWAY, with the first stream ID not processed (8).
	start = time.now()
	control: [64]u8
	got := 0
	for got == 0 && time.since(start) < 2 * time.Second {
		buf: [4096]u8
		for {
			m, from, md, re := net.recv_udp_metadata(c.socket, buf[:])
			if re != nil || m <= 0 {
				break
			}
			_ = quic.ingest_from_ecn(&c.transport, transport_now_us(), from, buf[:m], md.ecn, md.ecn_valid)
			// Read after each datagram: the close that follows the GOAWAY
			// ends the client's reads.
			k, _, _ := quic.read(&c.transport, 3, control[got:])
			got += k
		}
		thread.yield()
	}
	goaway := false
	for i in 0 ..< max(got - 2, 0) {
		if control[i] == u8(FRAME_GOAWAY) && control[i + 1] == 1 && control[i + 2] == 8 {
			goaway = true
		}
	}
	testing.expectf(t, goaway, "no GOAWAY(8) on the control stream: % x", control[:got])
}

// The hold starts when the first body octet is offered and lasts until the
// client has the server's close: the server's request idle (GOAWAY, then
// H3_NO_ERROR) a few hundred milliseconds after the response is acknowledged,
// and the drain that follows, which a loaded host or the sanitizer stretches
// past any fixed hold (2.5 s was not always enough at load 430-614).
// E2E_EXCHANGE_WAIT is the hang guard.

Tail_Hold :: struct {
	pool:    ^Pool,
	got:     int,
	first:   time.Time,
	started: bool,
}

tail_hold_write :: proc(data: rawptr, chunk: []u8, _: bool) -> (int, Body_Status) {
	s := cast(^Tail_Hold)data
	if !s.started {
		s.started = true
		s.first = time.now()
	}
	if !tail_hold_closed(s.pool) && time.since(s.first) < E2E_EXCHANGE_WAIT {
		return 0, .Pending
	}
	s.got += len(chunk)
	return len(chunk), .Ready
}

// Whether the pool's lane has the server's close.
tail_hold_closed :: proc(pool: ^Pool) -> bool {
	client := abuse_client(pool)

	if client == nil {
		return false
	}

	_, _, closed := quic.peer_close(&client.transport)

	return closed
}

// A response the transport has already received, and the application has not
// read, used to die with "peer closed" when the server's request idle closed
// the connection with H3_NO_ERROR. The server cannot see the application's
// pace: the body fits the receive window, so it is acknowledged and the
// connection goes quiet while the bytes sit in the buffer.
@(test)
h3_client_reads_a_buffered_tail_after_a_clean_close :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate          = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = abuse_handler,
		on_request_user      = server,
		on_request_release   = abuse_release,
		idle                 = {timeout = 30 * time.Second},
		request_idle_timeout = 400 * time.Millisecond,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker)
	defer {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
		thread.destroy(worker)
	}
	pool := new(Pool)
	defer free(pool)
	hold := Tail_Hold {
		pool = pool,
	}
	sink := Body_Sink {
		data  = &hold,
		write = tail_hold_write,
	}
	r: Client_Result
	pool_exchange_request(
		&r,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{
			method = "GET",
			target = "/200k",
			authority = "synthetic.invalid",
			body_sink = &sink,
			max_response_bytes = 200 * 1024,
		},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	defer pool_close(pool)
	testing.expectf(
		t,
		r.error == .None && r.status == 200 && hold.got == 200 * 1024,
		"buffered tail: %v %q status %d got %d",
		r.error,
		string(r.reason[:r.reason_len]),
		r.status,
		hold.got,
	)
	client := abuse_client(pool)
	testing.expect(t, client != nil, "the lane was dropped")
	if client != nil {
		code, application, closed := quic.peer_close(&client.transport)
		testing.expectf(
			t,
			closed && application && code == u64(Error_Code.H3_No_Error),
			"peer close: closed %v application %v code %#x",
			closed,
			application,
			code,
		)
	}
}

Close_Server :: struct {
	using abuse: Abuse_Server,
	code:        Error_Code,
	closed:      bool,
}

// Steps the listener, and once the held request reached the handler closes
// every connection with code, as the listener does at its request-idle limit.
close_worker :: proc(s: ^Close_Server) {
	for !sync.atomic_load(&s.stop) {
		listener_step(&s.listener)
		if !s.closed && sync.atomic_load(&s.calls) > 0 {
			for c in s.listener.peers {
				peer := live_of(c)

				if peer != nil && peer.adopted && !peer.dead {
					live_close_notify(peer, s.code)
					peer.reason = "test close"
					peer.dead = true
				}
			}
			s.closed = true
		}
		thread.yield()
	}
}

// A server that closes the connection while it holds the request, before any
// of the response: a clean close (H3_NO_ERROR) ends the exchange as
// Peer_Closed, the peer's orderly end; an error close is still Network.
@(test)
h3_client_reports_a_clean_close_before_the_response :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	for code in ([]Error_Code{.H3_No_Error, .H3_Internal_Error}) {
		server := new(Close_Server)
		defer free(server)
		server.code = code
		server.listener.config = {
			endpoint           = {net.IP4_Loopback, 0},
			get_certificate        = h3_test_get_certificate,
			get_certificate_user = store,
			on_request         = abuse_handler,
			on_request_user    = &server.abuse,
			on_request_release = abuse_release,
			idle               = {timeout = 30 * time.Second},
		}
		port, ok := listener_listen(&server.listener)
		assert(ok)
		worker := thread.create_and_start_with_poly_data(server, close_worker)
		pool := new(Pool)
		r: Client_Result
		pool_exchange_request(
			&r,
			pool,
			{net.IP4_Loopback, port},
			"synthetic.invalid",
			{method = "GET", target = "/hold", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)
		pool_close(pool)
		free(pool)
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
		thread.destroy(worker)
		listener_close(&server.listener)
		want := Client_Error.Peer_Closed if code == .H3_No_Error else .Network
		testing.expectf(t, r.error == want, "%v close: %v %q, want %v", code, r.error, string(r.reason[:r.reason_len]), want)
	}
}

// Writes the head of POST /upload with Content-Length 5 on stream id and
// leaves the stream open: the body is still to come.
abuse_post_head :: proc(c: ^Client, id: u64) -> bool {
	block := [?]u8 {
		0x00, 0x00, // Required Insert Count 0, Base 0
		0xd4, // :method POST
		0xd7, // :scheme https
		0x51, 7, '/', 'u', 'p', 'l', 'o', 'a', 'd', // :path
		0x50, 1, 'a', // :authority
		0x54, 1, '5', // content-length
	}
	frame: [2 + len(block)]u8
	frame[0] = 0x01
	frame[1] = u8(len(block))
	copy(frame[2:], block[:])
	n, e := quic.write(&c.transport, id, frame[:], false)
	return e == .None && n == len(frame)
}

// A client that resets only its sending side of a request stream (RESET_STREAM
// without STOP_SENDING) while the body is still to come cancels that request
// alone: the server answers RESET_STREAM H3_REQUEST_CANCELLED on the response
// side (RFC 9114 section 4.1.1), never calls the handler, gives the slot back
// and serves the next request on the same connection. A reset is a glitch:
// enough of them close the connection. The budget refills one token a
// second (RAPID_RESET_REFILL), as in h3_rapid_reset_exhausts_the_glitch_budget:
// the default 50 a second is spent within the test's 20 s only by more than
// 60 resets a second, and the loop below made 58 a second at load 144.
@(test)
h3_reset_without_stop_sending_cancels_only_its_request :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = abuse_handler,
		on_request_user      = server,
		on_request_release   = abuse_release,
		unproductive_frames  = RAPID_RESET_BURST,
		unproductive_refill  = RAPID_RESET_REFILL,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)
	sync.atomic_store(&server.calls, 0)
	sync.atomic_store(&server.releases, 0)
	scratch: [256]u8

	// Step both ends until done says so, or two seconds pass.
	settle :: proc(c: ^Client, server: ^Abuse_Server, done: proc(c: ^Client, server: ^Abuse_Server, id: u64) -> bool, id: u64) -> bool {
		start := time.now()
		for time.since(start) < 2 * time.Second {
			abuse_drive(c, false)
			listener_step(&server.listener)
			if done(c, server, id) {
				return true
			}
			thread.yield()
		}
		return false
	}
	head_arrived :: proc(c: ^Client, server: ^Abuse_Server, id: u64) -> bool {
		held, _ := abuse_slot_held(&server.listener, id)
		return held
	}
	reset_arrived :: proc(c: ^Client, server: ^Abuse_Server, id: u64) -> bool {
		_, reset := quic.receive_reset_error(&c.transport, id)
		return reset
	}

	testing.expect(t, abuse_post_head(c, 4))
	testing.expect(t, settle(c, server, head_arrived, 4), "the request head never took a slot")
	testing.expect_value(t, quic.reset_stream_with_error(&c.transport, 4, u64(Error_Code.H3_Request_Cancelled)), quic.Connection_Error.None)
	testing.expect(t, settle(c, server, reset_arrived, 4), "no RESET_STREAM answered the reset")
	code, _ := quic.receive_reset_error(&c.transport, 4)
	testing.expect_value(t, code, u64(Error_Code.H3_Request_Cancelled))
	_, _, _ = quic.read(&c.transport, 4, scratch[:])
	held, alive := abuse_slot_held(&server.listener, 4)
	testing.expect(t, !held && alive, "the cancelled request kept its slot, or the connection ended")
	testing.expect_value(t, sync.atomic_load(&server.calls), 0)
	testing.expect_value(t, sync.atomic_load(&server.releases), 0)

	// The next request on the connection is served.
	answered :: proc(c: ^Client, server: ^Abuse_Server, id: u64) -> bool {
		scratch: [256]u8
		_, fin, _ := quic.read(&c.transport, id, scratch[:])
		return fin
	}
	testing.expect(t, abuse_get(c, 8, "/"))
	testing.expect(t, settle(c, server, answered, 8), "the next request was not answered")
	testing.expect_value(t, sync.atomic_load(&server.calls), 1)
	_, reset := quic.receive_reset_error(&c.transport, 8)
	testing.expect(t, !reset, "the next request was reset")

	// Each reset spends the glitch budget: past its burst the connection
	// closes.
	next: u64 = 12
	start := time.now()
	for time.since(start) < 20 * time.Second && abuse_held(&server.listener) > 0 {
		if abuse_post_head(c, next) {
			id := next
			next += 4
			for spin := 0; spin < 50; spin += 1 {
				if held, _ := abuse_slot_held(&server.listener, id); held {
					break
				}
				abuse_drive(c, false)
				listener_step(&server.listener)
			}
			_ = quic.reset_stream_with_error(&c.transport, id, u64(Error_Code.H3_Request_Cancelled))
		}
		abuse_drive(c, false)
		listener_step(&server.listener)
		for id: u64 = 12; id < next; id += 4 {
			_, _, _ = quic.read(&c.transport, id, scratch[:])
		}
	}
	testing.expectf(t, abuse_held(&server.listener) == 0, "the connection survived %d resets", (next - 12) / 4)
	testing.expect_value(t, sync.atomic_load(&server.calls), 1)
	testing.expect_value(t, sync.atomic_load(&server.releases), 1)
}

// A unidirectional stream of an unknown or reserved type is not read to its
// end: the server aborts reading it with STOP_SENDING H3_STREAM_CREATION_ERROR
// (RFC 9114 section 6.2) and gives its slot back without waiting for the
// peer's FIN, so open-ended grease streams cannot hold the slot table. What
// still arrives on it is dropped and the connection goes on.
@(test)
h3_unknown_unidirectional_stream_is_stopped_and_freed :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = abuse_handler,
		on_request_user      = server,
		on_request_release   = abuse_release,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)

	// The client's control and QPACK streams are 2, 6 and 10: 14 is next. Its
	// type 0x21 is reserved (0x1f * 0 + 0x21); no FIN follows.
	grease := u64(14)
	n, e := quic.write(&c.transport, grease, []u8{0x21, 'g', 'r', 'e', 'a', 's', 'e'}, false)
	testing.expect(t, n == 7 && e == .None)
	stopped := false
	start := time.now()
	for time.since(start) < 2 * time.Second && !stopped {
		abuse_drive(c, false)
		listener_step(&server.listener)
		_, stopped = quic.receive_stop_error(&c.transport, grease)
		thread.yield()
	}
	testing.expect(t, stopped, "no STOP_SENDING for the unknown stream type")
	code, _ := quic.receive_stop_error(&c.transport, grease)
	testing.expect_value(t, code, u64(Error_Code.H3_Stream_Creation_Error))

	freed := false
	start = time.now()
	for time.since(start) < 2 * time.Second && !freed {
		abuse_drive(c, false)
		listener_step(&server.listener)
		held, alive := abuse_slot_held(&server.listener, grease)
		testing.expect(t, alive, "the connection ended")
		freed = !held
		thread.yield()
	}
	testing.expect(t, freed, "the unknown stream kept its slot")

	// The connection serves the next request.
	answered := false
	testing.expect(t, abuse_get(c, 4, "/"))
	scratch: [256]u8
	start = time.now()
	for time.since(start) < 2 * time.Second && !answered {
		abuse_drive(c, false)
		listener_step(&server.listener)
		_, answered, _ = quic.read(&c.transport, 4, scratch[:])
		thread.yield()
	}
	testing.expect(t, answered, "the next request was not answered")
	_, alive := abuse_slot_held(&server.listener, 4)
	testing.expect(t, alive, "the connection ended")
}

// A request refused before it was read whole (here a HEADERS frame larger
// than the stream buffer: 431) gets its response and then STOP_SENDING
// H3_NO_ERROR, so the client stops uploading what the server will not read
// (RFC 9114 section 4.1). The response itself is complete: FIN, no reset.
@(test)
h3_refused_request_is_answered_then_stopped :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = abuse_handler,
		on_request_user      = server,
		on_request_release   = abuse_release,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)
	sync.atomic_store(&server.calls, 0)

	// HEADERS announcing 100000 octets (varint 0x800186a0), a few sent.
	head := [?]u8{0x01, 0x80, 0x01, 0x86, 0xa0, 0x00, 0x00, 0xd1}
	n, e := quic.write(&c.transport, 4, head[:], false)
	testing.expect(t, n == len(head) && e == .None)
	response: [512]u8
	got := 0
	fin, stopped := false, false
	start := time.now()
	for time.since(start) < 2 * time.Second && !(fin && stopped) {
		abuse_drive(c, false)
		listener_step(&server.listener)
		if !fin {
			read, end, _ := quic.read(&c.transport, 4, response[got:])
			got += read
			fin = end
		}
		_, stopped = quic.receive_stop_error(&c.transport, 4)
		thread.yield()
	}
	testing.expect(t, fin, "the refusal did not end with FIN")
	testing.expect(t, got > 0, "no response")
	_, reset := quic.receive_reset_error(&c.transport, 4)
	testing.expect(t, !reset, "the response was reset")
	testing.expect(t, stopped, "no STOP_SENDING after the refusal")
	code, _ := quic.receive_stop_error(&c.transport, 4)
	testing.expect_value(t, code, u64(Error_Code.H3_No_Error))
	testing.expect_value(t, sync.atomic_load(&server.calls), 0)
	_, alive := abuse_slot_held(&server.listener, 4)
	testing.expect(t, alive, "the connection ended")
}

// A client may have 100 requests open at once on one connection by default
// (RFC 9114 section 6.1: "at least 100 request streams SHOULD be permitted at
// a time"): each takes a slot and reaches its handler, none is refused, and
// the transport refuses the client a stream past the advertised limit.
@(test)
h3_hundred_concurrent_requests_reach_their_handlers :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = abuse_handler,
		on_request_user      = server,
		on_request_release   = abuse_release,
	}
	server.listener.config.max_request_streams = REQUEST_STREAMS
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)
	sync.atomic_store(&server.calls, 0)

	// The setup request took stream 0; once it closed the server raised the
	// limit by one (MAX_STREAMS), so 100 more fit at once, 4 through 400.
	start := time.now()
	for time.since(start) < 2 * time.Second && c.transport.peer_bidi_streams < u64(REQUEST_STREAMS) + 1 {
		abuse_drive(c, false)
		listener_step(&server.listener)
		thread.yield()
	}
	for i in 0 ..< REQUEST_STREAMS {
		testing.expectf(t, abuse_get(c, u64(4 + 4 * i), "/hold"), "request %d was not written", i)
	}
	start = time.now()
	for time.since(start) < 10 * time.Second && sync.atomic_load(&server.calls) < REQUEST_STREAMS {
		abuse_drive(c, false)
		listener_step(&server.listener)
		thread.yield()
	}
	testing.expect_value(t, sync.atomic_load(&server.calls), REQUEST_STREAMS)
	for i in 0 ..< REQUEST_STREAMS {
		id := u64(4 + 4 * i)
		held, alive := abuse_slot_held(&server.listener, id)
		testing.expectf(t, held && alive, "request %d holds no slot", id)
		_, reset := quic.receive_reset_error(&c.transport, id)
		testing.expectf(t, !reset, "request %d was refused", id)
	}
	testing.expect_value(t, c.transport.peer_bidi_streams, u64(REQUEST_STREAMS) + 1)
	testing.expect(t, quic.stream_admission(&c.transport, u64(4 + 4 * REQUEST_STREAMS)) != .None, "a stream past the limit was admitted")
}


// RFC 9000 section 10.2.1: a connection in the closing state answers the
// peer's packets with its CONNECTION_CLOSE. The listener keeps a connection it
// closed in its slot until quic.drain_complete: when the first close is lost,
// the client's next packet brings it again, so the client learns the code at
// once instead of waiting out its idle timeout. The slot is freed once the
// closing period (three probe timeouts) ends.
@(test)
h3_closed_connection_resends_its_close_until_drained :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = abuse_handler,
		on_request_user      = server,
		idle                 = {timeout = 30 * time.Second},
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)
	peer: ^Live
	for p in server.listener.peers {
		if p != nil && p.adopted {
			peer = live_of(p)
		}
	}
	if !testing.expect(t, peer != nil) {
		return
	}
	// A closing period of about 1.6 s, long enough to watch on loopback.
	peer.transport.model.smoothed_rtt = 500 * quic.MICROS
	peer.transport.model.rttvar = 0
	die(peer, "test close")

	// The close is lost: what reaches the client's socket now is dropped unread.
	buf: [4096]u8
	lost := false
	for deadline := time.tick_add(time.tick_now(), 100 * time.Millisecond); time.tick_diff(time.tick_now(), deadline) > 0; {
		n, _, e := net.recv_udp(c.socket, buf[:])
		lost ||= e == nil && n > 0
	}
	testing.expect(t, lost, "the server sent no close")
	_, _, closed := quic.peer_close(&c.transport)
	testing.expect(t, !closed)

	// The client's next packet is answered with the close.
	abuse_drive(c, true)
	for deadline := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT); !closed && time.tick_diff(time.tick_now(), deadline) > 0; {
		listener_step(&server.listener)
		abuse_drive(c, false)
		_, _, closed = quic.peer_close(&c.transport)
	}
	code, application, _ := quic.peer_close(&c.transport)
	testing.expectf(t, closed && application && code == u64(Error_Code.H3_Internal_Error), "peer close: %v %v %#x", closed, application, code)
	still := false
	for p in server.listener.peers {
		still ||= live_of(p) == peer
	}
	testing.expect(t, still, "the closing connection left its slot early")
	testing.expect_value(t, listener_occupied(&server.listener), 0)

	// The closing period ends and the slot is freed.
	for deadline := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT); still && time.tick_diff(time.tick_now(), deadline) > 0; {
		listener_step(&server.listener)
		still = false
		for p in server.listener.peers {
			still ||= p != nil
		}
	}
	testing.expect(t, !still, "the closing connection was never freed")
}

// The response account of the request on stream id, and whether its
// response has waited on the peer yet.
abuse_response_rate :: proc(s: ^Server, id: u64) -> (charged: time.Duration, started: bool) {
	for c in s.peers {
		p := live_of(c)

		if p == nil || !p.adopted || p.dead {
			continue
		}
		for slot_at in 0 ..< LIVE_STREAMS {
			slot := live_slot_at(p, slot_at) or_continue
			if slot.used && slot.id == id {
				return slot.rate.charged, slot.rate_started
			}
		}
	}
	return
}

// Handler time is the server's, never the client's (A4): a response held
// back by a client that does not read is charged the time the connection
// waits on that client, not the time another request's handler runs on the
// listener's thread. /big fills the client's stream window and waits; then
// /slow-handler's handler takes ABUSE_SLOW_HANDLER on each of its
// ABUSE_SLOW_CALLS calls, one a pass. Before, each pass charged /big the
// handler's run since its last tick, up to a tick, so it was charged about
// all of the handler time; now it is charged only the passes' gaps.
@(test)
h3_response_rate_does_not_charge_another_requests_handler :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = abuse_handler,
		on_request_user      = server,
		on_request_release   = abuse_release,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)

	testing.expect(t, abuse_get(c, 4, "/big"))
	// A hang guard: the window fills in a few steps.
	for until := time.tick_now(); time.tick_since(until) < 30 * time.Second; {
		abuse_drive(c, false)
		listener_step(&server.listener)
		if _, started := abuse_response_rate(&server.listener, 4); started {
			break
		}
	}
	before, started := abuse_response_rate(&server.listener, 4)
	if !testing.expect(t, started, "/big waited on the client") {
		return
	}

	testing.expect(t, abuse_get(c, 8, "/slow-handler"))
	for until := time.tick_now(); server.slow_calls < ABUSE_SLOW_CALLS && time.tick_since(until) < 60 * time.Second; {
		abuse_drive(c, false)
		listener_step(&server.listener)
	}
	after, _ := abuse_response_rate(&server.listener, 4)
	charged := after - before
	fmt.eprintfln("handlers ran %v in %d calls; /big was charged %v meanwhile", server.slow_ran, server.slow_calls, charged)
	testing.expect_value(t, server.slow_calls, ABUSE_SLOW_CALLS)
	testing.expectf(t, charged < server.slow_ran / 2, "/big was charged %v of the %v the other handler ran", charged, server.slow_ran)
}

// Refusing a client that proved its address (at a full table, or the
// handshake cap) allocates nothing: CONNECTION_REFUSED goes out in an Initial
// sealed with the keys of the client's Destination Connection ID, from a
// buffer on the stack. Before, each refusal built and freed a connection's
// whole state (about 870 KB), with no limit on how often. The refusals a
// listener sends are rate limited too.
@(test)
h3_refusal_allocates_nothing :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Server)
	defer free(server)
	server.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
	}
	_, ok := listener_listen(server)
	assert(ok)
	defer listener_close(server)
	client := batch_test_socket()
	defer net.close(client)
	client_endpoint, ee := net.bound_endpoint(client)
	assert(ee == .None)
	destination := []u8{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	source := []u8{1, 2, 3, 4, 5, 6, 7, 8}
	initial := auth_test_initial(t, .Client, destination, source, destination)
	// Every refusal is made within one turn, whose clock does not move, so
	// the budget does not refill between them.
	tick, wall := quic.turn_begin()
	defer quic.turn_end(tick, wall)
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	{
		context.allocator = mem.tracking_allocator(&tracker)
		server_refuse(server, initial[:], client_endpoint, {}, {})
	}
	testing.expectf(t, tracker.total_allocation_count == 0, "a refusal allocated %d times, %d octets", tracker.total_allocation_count, tracker.total_memory_allocated)
	testing.expect_value(t, server.ln.refusals_sent, u64(1))

	// The client opens it with the keys of the ID it chose, and reads
	// CONNECTION_REFUSED (0x02).
	batch_test_ready(client)
	reply: [256]u8
	n, _, re := net.recv_udp(client, reply[:])
	assert(re == nil)
	view, _, de := quic.packet_decode_v1(reply[:n])
	testing.expect(t, de == .None && view.kind == .Initial)
	testing.expect_value(t, string(view.invariant.destination_id), string(source))
	pair, ke := quic.initial_keys_derive_v1(destination)
	defer quic.initial_key_pair_clear(&pair)
	assert(ke == .None)
	testing.expect_value(t, quic.initial_header_protection_remove(reply[:n], &pair.server), quic.Protection_Error.None)
	header_end := view.packet_number_offset + int(reply[0] & 3) + 1
	plain: [64]u8
	pn, oe := quic.initial_payload_open(plain[:], reply[:header_end], reply[header_end:n], &pair.server, 0)
	testing.expect_value(t, oe, quic.Protection_Error.None)
	parsed, parsed_ok := quic.parse_frames(plain[:pn])
	testing.expect(t, parsed_ok && parsed.close && !parsed.close_application)
	testing.expect_value(t, parsed.close_error, u64(0x02))

	// Past the listener's burst, a refusal is counted and not sent. Each
	// address has a budget of its own besides, so the burst is spent by one
	// refusal each from as many addresses.
	for i in 0 ..< quic.LISTENER_REFUSAL_BURST {
		other := net.Endpoint{net.IP4_Address{127, 0, 1, u8(i + 1)}, client_endpoint.port}
		server_refuse(server, initial[:], other, {}, {})
	}

	testing.expect_value(t, server.ln.refusals_sent, u64(quic.LISTENER_REFUSAL_BURST))
	testing.expect_value(t, server.ln.refusals_limited, u64(1))
}
