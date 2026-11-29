package http3

// One client against the listener's shared resources: the connection table,
// the handshakes in it, a response and the handlers a connection starts
// (audit 080). Each test drives the listener on the test's thread or a worker
// and the client's transport by hand where it must misbehave.

import "shared:async/tls"
import credential_store "shared:async/tls/credentials/store"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "shared:async/quic/conn"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(private = "file")
Abuse_Server :: struct {
	listener: Listener,
	stop:     bool,
	calls:    int,
	releases: int,
}

@(private = "file")
abuse_big_body: [2 * 1024 * 1024]u8

// /big answers 2 MiB, /hold never answers, anything else "ok".
@(private = "file")
abuse_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Abuse_Server)user
	if r.user_data == nil {
		sync.atomic_add(&s.calls, 1)
		r.user_data = rawptr(uintptr(1))
	}
	switch r.target {
	case "/big":
		response^ = {status = 200, body = abuse_big_body[:]}
	case "/hold":
		return .Pending
	case:
		response^ = {status = 200, body = transmute([]u8)string("ok")}
	}
	return .Ready
}

@(private = "file")
abuse_release :: proc(user: rawptr, r: ^Server_Request) {
	s := cast(^Abuse_Server)user
	sync.atomic_add(&s.releases, 1)
}

@(private = "file")
abuse_worker :: proc(s: ^Abuse_Server) {
	for !sync.atomic_load(&s.stop) {
		listener_step(&s.listener)
		thread.yield()
	}
}

@(private = "file")
abuse_roots :: proc() -> ^tls.Root_Pool {
	roots := new(tls.Root_Pool)
	assert(tls.root_pool_parse(roots, #load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem")) == nil)
	return roots
}

@(private = "file")
abuse_roots_free :: proc(roots: ^tls.Root_Pool) {
	tls.root_pool_destroy(roots)
	free(roots)
}

@(private = "file")
abuse_request :: proc(pool: ^Pool, port: int, roots: ^tls.Root_Pool, target: string = "/", budget := 8 * time.Second) -> Client_Result {
	return pool_exchange_request(
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = target, authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), budget),
	)
}

@(private = "file")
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
@(private = "file")
abuse_connect :: proc(t: ^testing.T, server: ^Abuse_Server, pool: ^Pool, port: int, roots: ^tls.Root_Pool) -> ^Client {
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
@(private = "file")
abuse_drive :: proc(c: ^Client, ping: bool) {
	now := transport_now()
	buf: [4096]u8
	for {
		n, from, md, e := net.recv_udp_metadata(c.socket, buf[:])
		if e != nil || n <= 0 {
			break
		}
		_ = conn.ingest_from_ecn(&c.transport, now, from, buf[:n], md.ecn, md.ecn_valid)
	}
	if ping {
		_ = conn.queue_ping(&c.transport)
	}
	timer := conn.timer(&c.transport, now)
	out: [1500]u8
	if timer.armed && timer.at <= now {
		n, _ := conn.on_timeout(&c.transport, now, out[:1200])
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
@(private = "file")
abuse_get :: proc(c: ^Client, id: u64, target: string) -> bool {
	block: [64]u8
	at := copy(block[:], []u8{0x00, 0x00, 0xd1, 0xd7, 0x51, u8(len(target))})
	at += copy(block[at:], target)
	at += copy(block[at:], []u8{0x50, 0x01, 'a'})
	frame: [80]u8
	frame[0] = 0x01
	frame[1] = u8(at)
	copy(frame[2:], block[:at])
	n, e := conn.write(&c.transport, id, frame[:2 + at], true)
	return e == .None && n == 2 + at
}

@(private = "file")
abuse_held :: proc(s: ^Listener) -> int {
	held := 0
	for p in s.peers {
		if p != nil && p.adopted && !p.dead {
			held += 1
		}
	}
	return held
}

// Spoofable PING-only Initials, each for a connection of its own.
@(private = "file")
abuse_strangers :: proc(t: ^testing.T, sender: net.UDP_Socket, port, count: int, tag: u8) {
	for index in 0 ..< count {
		name: [8]u8
		id := transmute([]u8)fmt.bprintf(name[:], "abu%c%04d", tag, index)
		packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, u8(index)}, id)
		sent, error := net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
		assert(error == nil && sent == len(packet))
	}
}

@(private = "file")
abuse_retries :: proc(sender: net.UDP_Socket) -> int {
	count := 0
	for {
		packet: [4096]u8
		n, _, error := net.recv_udp(sender, packet[:])
		if error != nil || n <= 0 {
			return count
		}
		view, _, decoded := quic.packet_decode_v1(packet[:n], LIVE_SCID_LEN)
		if decoded == .None && view.kind == .Retry {
			count += 1
		}
	}
}

@(private = "file")
ABUSE_WAIT :: 5 * time.Second

@(private = "file")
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
	testing.set_fail_timeout(t, 60 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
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
		roots:  ^tls.Root_Pool,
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
	testing.expect(t, abuse_retries(sender) > 0, "the flood was answered with Retry")
}

// F2 (i): with Retry off, a full table of handshakes younger than about one
// probe timeout is not cycled by unproven newcomers; an older one is given up.
@(test)
h3_young_handshake_is_not_displaced_by_an_unproven_newcomer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 40 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	listener := new(Listener)
	defer free(listener)
	listener.config = {
		endpoint          = {net.IP4_Loopback, 0},
		credentials       = store,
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
	testing.expect_value(t, abuse_retries(sender), 0)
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
h3_listener_challenges_under_pressure_without_retry :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 40 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	listener := new(Listener)
	defer free(listener)
	listener.config = {
		endpoint          = {net.IP4_Loopback, 0},
		credentials       = store,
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
		retries += abuse_retries(sender)
		thread.yield()
	}
	testing.expect_value(t, listener.admitted, u64(3))
	testing.expect_value(t, retries, 1)
	testing.expect_value(t, listener.evicted, u64(0))
}

@(private = "file")
Abuse_Newcomer :: struct {
	port:   int,
	roots:  ^tls.Root_Pool,
	budget: time.Duration,
	result: Client_Result,
	took:   time.Duration,
	done:   bool,
}

@(private = "file")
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
@(private = "file")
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
	testing.set_fail_timeout(t, 60 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	server := new(Abuse_Server)
	defer free(server)
	HELD :: 4
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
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
	testing.expect_value(t, abuse_held(&server.listener), HELD)
	// 6 s of PINGs: three idle timeouts.
	abuse_ping_for(server, clients[:], 6 * time.Second)
	testing.expect_value(t, abuse_held(&server.listener), 0)
	testing.expect_value(t, listener_occupied(&server.listener), 0)
}

// F1 (a): a full table of connections that make no request, kept alive with
// PINGs, gives up the quietest one to a newcomer, long before
// request_idle_timeout (10 s here).
@(test)
h3_full_table_gives_up_a_quiet_connection_for_a_new_client :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	server := new(Abuse_Server)
	defer free(server)
	HELD :: 4
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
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
		budget = 4 * time.Second,
	}
	th := thread.create_and_start_with_poly_data(newcomer, abuse_newcomer)
	abuse_ping_for(server, clients[:], 6 * time.Second, &newcomer.done)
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
	testing.set_fail_timeout(t, 60 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	server := new(Abuse_Server)
	defer free(server)
	HELD :: 2
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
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
// limit apart, stays open: one connection serves them all.
@(test)
h3_connection_with_periodic_requests_stays_open :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	server := new(Abuse_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
		on_request      = abuse_handler,
		on_request_user = server,
		idle            = {timeout = 2 * time.Second},
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker)
	pool := new(Pool)
	defer free(pool)
	for index in 0 ..< 6 {
		r := abuse_request(pool, port, roots)
		if !testing.expectf(t, r.error == .None && r.status == 200, "request %d: %v", index, r.error) {
			break
		}
		time.sleep(time.Second)
	}
	pool_close(pool)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, server.listener.admitted, u64(1))
}
