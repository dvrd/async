package http3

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
	slow_calls: int,
	slow_ran:   time.Duration,
}

ABUSE_SLOW_HANDLER :: 300 * time.Millisecond
ABUSE_SLOW_CALLS :: 10

abuse_big_body: [2 * 1024 * 1024]u8
abuse_kilobyte: [1024]u8

abuse_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Abuse_Server)user
	if r.user_data == nil {
		sync.atomic_add(&s.calls, 1)
		r.user_data = rawptr(uintptr(1))
	}
	switch r.target {
	case "/big":
		response^ = {status = .OK, body = abuse_big_body[:]}
	case "/1k":
		response^ = {status = .OK, body = abuse_kilobyte[:]}
	case "/200k":
		response^ = {status = .OK, body = abuse_big_body[:200 * 1024]}
	case "/mid":
		response^ = {status = .OK, body = abuse_big_body[:1024 * 1024]}
	case "/events":
		r.response_min_rate = -1
		response^ = {
			status = .OK,
			stream = {next = proc(data: rawptr, destination: []u8) -> (int, Stream_Status) {
					return copy(destination, abuse_big_body[:256]), .Chunk
				}},
		}
	case "/hold":
		return .Pending
	case "/upload":
		octets: [64]u8
		_, status := request_body_read(r, octets[:])

		for status == .Chunk {
			_, status = request_body_read(r, octets[:])
		}

		if status != .Done {
			return .Pending
		}

		response^ = {status = .OK, body = transmute([]u8)string("ok")}
	case "/slow-handler":
		started := time.tick_now()
		time.sleep(ABUSE_SLOW_HANDLER)
		s.slow_ran += time.tick_since(started)
		s.slow_calls += 1
		if s.slow_calls < ABUSE_SLOW_CALLS {
			return .Pending
		}
		response^ = {status = .OK, body = transmute([]u8)string("ok")}
	case:
		response^ = {status = .OK, body = transmute([]u8)string("ok")}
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

abuse_request :: proc(pool: ^Pool, port: int, roots: ^tls.Cert_Pool, target: string = "/", budget := E2E_EXCHANGE_WAIT) -> (result: Client_Result) {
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

abuse_connect :: proc(t: ^testing.T, server: ^Abuse_Server, pool: ^Pool, port: int, roots: ^tls.Cert_Pool) -> ^Client {
	sync.atomic_store(&server.stop, false)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker)
	r := abuse_request(pool, port, roots)
	testing.expectf(t, r.error == .None && r.status == .OK, "setup request: %v %d", r.error, r.status)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	c := abuse_client(pool)
	assert(c != nil)
	assert(net.set_blocking(c.socket, false) == nil)
	return c
}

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

ABUSE_WAIT :: E2E_EXCHANGE_WAIT

Abuse_Delayed :: struct {
	at:   time.Time,
	to:   net.Endpoint,
	n:    int,
	data: [1500]u8,
}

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
		l.result = abuse_request(pool, l.port, l.roots)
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
	testing.expectf(t, legit.result.error == .None && legit.result.status == .OK, "the real client failed: %v", legit.result.error)
	testing.expect(t, sent >= LISTENER_CONNECTIONS, "the flood ran")
	testing.expect(t, abuse_retries(&server.listener, sender) > 0, "the flood was answered with Retry")
}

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
	start := time.now()
	for abuse_held(&server.listener) > 0 && time.since(start) < E2E_EXCHANGE_WAIT {
		abuse_ping_for(server, clients[:], 50 * time.Millisecond)
	}
	took := time.since(start)
	testing.expect_value(t, abuse_held(&server.listener), 0)
	testing.expectf(t, took >= 1800 * time.Millisecond, "the last connection closed after %v, before the limit", took)
	testing.expect_value(t, listener_occupied(&server.listener), 0)
}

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
		idle            = {timeout = E2E_OUT_OF_REACH},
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
		pools[i].config.idle = {timeout = E2E_OUT_OF_REACH}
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
		newcomer.result.error == .None && newcomer.result.status == .OK,
		"the newcomer was shut out: %v after %v",
		newcomer.result.error,
		newcomer.took,
	)
	testing.expect_value(t, server.listener.evicted_idle, u64(1))
}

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
		if !testing.expectf(t, r.error == .None && r.status == .OK, "request %d: %v", index, r.error) {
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

abuse_slot_held :: proc(s: ^Server, id: u64) -> (held, alive: bool) {
	for c in s.peers {
		p := live_of(c)

		if p == nil || !p.adopted || p.dead {
			continue
		}
		alive = true
		for slot := p.requests.first; slot != nil; slot = slot.next {
			if slot.id == id && !slot.released {
				held = true
			}
		}
	}
	return
}

abuse_uni_held :: proc(s: ^Server, id: u64) -> (held, alive: bool) {
	for c in s.peers {
		p := live_of(c)

		if p == nil || !p.adopted || p.dead {
			continue
		}

		alive = true
		held ||= live_uni_find(p, id) != nil
	}

	return held, alive
}

abuse_unread :: proc(t: ^testing.T, config: Live_Config, target: string, window: time.Duration) -> (held, alive: bool, calls, releases: int) {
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
	pool.config.idle = {timeout = E2E_OUT_OF_REACH}
	c := abuse_connect(t, server, pool, port, roots)
	testing.expect(t, abuse_get(c, 4, target))
	taken := false
	began := time.tick_now()
	opened, pinged: time.Tick
	for {
		listener_step(&server.listener)
		held, alive = abuse_slot_held(&server.listener, 4)
		if held && !taken {
			taken = true
			opened = time.tick_now()
		}
		if taken && (!held || time.tick_since(opened) >= window) {
			break
		}
		if !taken && time.tick_since(began) >= ABUSE_WAIT {
			break
		}
		ping := time.tick_since(pinged) >= 500 * time.Millisecond
		if ping {
			pinged = time.tick_now()
		}
		abuse_drive(c, ping)
		thread.yield()
	}
	testing.expect(t, taken, "the server took the request")
	return held, alive, sync.atomic_load(&server.calls), sync.atomic_load(&server.releases)
}

@(test)
h3_unread_response_is_reset_by_the_rate_rule :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	config := Live_Config {
		endpoint            = {net.IP4_Loopback, 0},
		get_certificate         = h3_test_get_certificate,
		get_certificate_user = store,
		idle                = {timeout = E2E_OUT_OF_REACH},
		request_timeout     = 2 * time.Second,
		response_rate_grace = 2 * time.Second,
		request_idle_timeout = -1,
	}
	held, alive, calls, releases := abuse_unread(t, config, "/big", ABUSE_WAIT)
	testing.expect(t, !held, "the unread response still holds its slot")
	testing.expect(t, alive, "only the stream is reset; the connection stays")
	testing.expect_value(t, calls, 2)
	testing.expect_value(t, releases, calls)
}

@(test)
h3_streaming_response_with_the_opt_out_survives :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	config := Live_Config {
		endpoint            = {net.IP4_Loopback, 0},
		get_certificate         = h3_test_get_certificate,
		get_certificate_user = store,
		idle                = {timeout = E2E_OUT_OF_REACH},
		response_rate_grace = time.Second,
	}
	held, alive, _, _ := abuse_unread(t, config, "/events", 4 * time.Second)
	testing.expect(t, held && alive, "the opted-out stream was reset")
}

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
	testing.expectf(t, r.error == .None && r.status == .OK, "the slow download failed: %v", r.error)
	testing.expect_value(t, slow.accepted, 1024 * 1024)
	pool_close(pool)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)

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
	testing.expectf(t, cut.error == .Peer_Reset, "a download below the minimum rate: %v after %v", cut.error, took)
	testing.expect(t, slower.accepted < 1024 * 1024)
}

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

Abuse_Rate_Hold :: struct {
	server: ^Abuse_Server,
	held:   bool,
}

abuse_rate_hold :: proc(s: ^Server) -> bool {
	for c in s.peers {
		p := live_of(c)

		if p == nil || p.rate_waiting == 0 {
			continue
		}

		for slot := p.requests.first; slot != nil; slot = slot.next {
			if slot.rate.waiting {
				slot.rate.last -= i64(ABUSE_HELD_HOLD)
				return true
			}
		}
	}

	return false
}

abuse_rate_hold_worker :: proc(h: ^Abuse_Rate_Hold) {
	for !sync.atomic_load(&h.server.stop) {
		listener_step(&h.server.listener)

		if !h.held {
			h.held = abuse_rate_hold(&h.server.listener)
		}

		thread.yield()
	}
}

abuse_count_write :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, Body_Status) {
	(cast(^int)data)^ += len(chunk)

	return len(chunk), .Ready
}

ABUSE_HELD_RATE :: 64 * 1024
ABUSE_HELD_GRACE :: 2 * time.Minute
ABUSE_HELD_HOLD :: 10 * time.Minute

@(test)
h3_response_rate_spares_a_reader_while_the_listener_is_held :: proc(t: ^testing.T) {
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
	hold := Abuse_Rate_Hold {
		server = server,
	}
	worker := thread.create_and_start_with_poly_data(&hold, abuse_rate_hold_worker)
	pool := new(Pool)
	defer free(pool)
	received: int
	sink := Body_Sink {
		data  = &received,
		write = abuse_count_write,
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
	pool_close(pool)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	testing.expect(t, hold.held, "no response waited for its reader while the listener stood still")
	testing.expectf(t, r.error == .None && r.status == .OK, "the reader failed: %v after %d octets", r.error, received)
	testing.expect_value(t, received, 1024 * 1024)
}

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
	bound := RAPID_RESET_BURST + RAPID_RESET_REFILL * (int(time.duration_seconds(took)) + 1) + int(SERVER_REQUEST_STREAM_LIMIT)
	testing.expectf(t, calls <= bound, "%d handlers started in %v on one connection (opened %d)", calls, took, opened)
	testing.expect_value(t, abuse_held(&server.listener), 0)
	testing.expect_value(t, sync.atomic_load(&server.releases), calls)
}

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
		if !testing.expectf(t, r.error == .None && r.status == .OK, "request %d: %v", index, r.error) {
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
		if !testing.expectf(t, r.error == .None && r.status == .OK, "request %d: %v", index, r.error) {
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

abuse_flush :: proc(c: ^Client) {
	out: [1500]u8
	for _ in 0 ..< 8 {
		n, to, e := application_pump(&c.transport, c.migration_ready, c.peer, transport_now_us(), out[:1200])
		if e != .None || n == 0 {
			break
		}
		_, _ = net.send_udp(c.socket, out[:n], to)
	}
}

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
	got := 0
	fin := false
	buf: [4096]u8
	scratch: [65536]u8
	start = time.now()
	for !fin && time.since(start) < ABUSE_WAIT {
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
		idle            = {timeout = E2E_OUT_OF_REACH},
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	pool.config.idle = {timeout = E2E_OUT_OF_REACH}
	c := abuse_connect(t, server, pool, port, roots)
	p := live_of(server.listener.peers[0])
	assert(p != nil && p.adopted)
	start := time.now()
	for live_requests_in_flight(p) && time.since(start) < ABUSE_WAIT {
		listener_step(&server.listener)
		abuse_drive(c, false)
		thread.yield()
	}
	testing.expect(t, !live_requests_in_flight(p))
	testing.expect_value(t, listener_evict_candidate(&server.listener, true), 0)
	testing.expect(t, abuse_get(c, 4, "/"))
	out: [1500]u8
	n, _, e := application_pump(&c.transport, c.migration_ready, c.peer, transport_now_us(), out[:1200])
	assert(e == .None && n > 0)
	testing.expect_value(t, quic.ingest_from_ecn(&p.transport, transport_now_us(), p.peer, out[:n], .Not_ECT, false), quic.Connection_Error.None)
	testing.expect(t, live_requests_in_flight(p), "unread request octets are in flight")
	testing.expect_value(t, listener_evict_candidate(&server.listener, true), -1)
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
	start = time.now()
	control: [64]u8
	got := 0
	for got == 0 && time.since(start) < ABUSE_WAIT {
		buf: [4096]u8
		for {
			m, from, md, re := net.recv_udp_metadata(c.socket, buf[:])
			if re != nil || m <= 0 {
				break
			}
			_ = quic.ingest_from_ecn(&c.transport, transport_now_us(), from, buf[:m], md.ecn, md.ecn_valid)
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

tail_hold_closed :: proc(pool: ^Pool) -> bool {
	client := abuse_client(pool)

	if client == nil {
		return false
	}

	_, _, closed := quic.peer_close(&client.transport)

	return closed
}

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
		r.error == .None && r.status == .OK && hold.got == 200 * 1024,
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

abuse_post_head :: proc(c: ^Client, id: u64) -> bool {
	block := [?]u8 {
		0x00, 0x00,
		0xd4,
		0xd7,
		0x51, 7, '/', 'u', 'p', 'l', 'o', 'a', 'd',
		0x50, 1, 'a',
		0x54, 1, '5',
	}
	frame: [2 + len(block)]u8
	frame[0] = 0x01
	frame[1] = u8(len(block))
	copy(frame[2:], block[:])
	n, e := quic.write(&c.transport, id, frame[:], false)
	return e == .None && n == len(frame)
}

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

	settle :: proc(c: ^Client, server: ^Abuse_Server, done: proc(c: ^Client, server: ^Abuse_Server, id: u64) -> bool, id: u64) -> bool {
		start := time.now()
		for time.since(start) < ABUSE_WAIT {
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
	testing.expect_value(t, sync.atomic_load(&server.calls), 1)
	testing.expect_value(t, sync.atomic_load(&server.releases), 1)

	answered :: proc(c: ^Client, server: ^Abuse_Server, id: u64) -> bool {
		scratch: [256]u8
		_, fin, _ := quic.read(&c.transport, id, scratch[:])
		return fin
	}
	testing.expect(t, abuse_get(c, 8, "/"))
	testing.expect(t, settle(c, server, answered, 8), "the next request was not answered")
	testing.expect_value(t, sync.atomic_load(&server.calls), 2)
	_, reset := quic.receive_reset_error(&c.transport, 8)
	testing.expect(t, !reset, "the next request was reset")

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
	testing.expect_value(t, sync.atomic_load(&server.releases), sync.atomic_load(&server.calls))
}

@(test)
h3_instructions_that_wait_for_room_are_read_when_there_is_room :: proc(t: ^testing.T) {
	NO_CAPACITY :: 0x20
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
	live: ^Live

	for held in server.listener.peers {
		if p := live_of(held); p != nil do live = p
	}

	instructions: [100]u8
	mem.set(&instructions, NO_CAPACITY, len(instructions))
	live.encoder.opened = false
	out_compact(&live.decoder)
	assert(out_grow(&live.qpack, &live.decoder))
	live.decoder.n = OUT_MOST
	wrote, e := quic.write(&c.transport, c.encoder_out.id, instructions[:], false)
	assert(wrote == len(instructions) && e == .None)

	for room in ([2]bool{false, true}) {
		if room do live.encoder.opened = true
		listener_mark(&server.listener, live.serial)
		wanted := 0 if room else len(instructions)
		waiting := -1

		for began := time.tick_now(); waiting != wanted && time.tick_since(began) < ABUSE_WAIT; {
			abuse_drive(c, false)
			listener_step(&server.listener)
			stream := live_uni_find(live, c.encoder_out.id)
			waiting = stream.contig - stream.parsed if stream != nil else -1
			thread.yield()
		}

		testing.expectf(t, waiting == wanted, "room %v: %d octets of instructions wait", room, waiting)
		testing.expect(t, !live.dead, live.reason)
	}
}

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

	FIRST :: 14

	for round in u64(0) ..< 3 * PEER_UNI_STREAMS {
		grease := FIRST + 4 * round
		wrote := 0
		stopped := false
		start := time.now()
		for time.since(start) < ABUSE_WAIT && !stopped {
			if wrote == 0 {
				wrote, _ = quic.write(&c.transport, grease, []u8{0x21, 'g', 'r', 'e', 'a', 's', 'e'}, false)
			}
			abuse_drive(c, false)
			listener_step(&server.listener)
			_, stopped = quic.receive_stop_error(&c.transport, grease)
			thread.yield()
		}
		testing.expectf(t, wrote == 7, "stream %d: the server allowed no further one-way stream", grease)
		if !testing.expectf(t, stopped, "stream %d: no STOP_SENDING for the unknown stream type", grease) do return
		code, _ := quic.receive_stop_error(&c.transport, grease)
		testing.expect_value(t, code, u64(Error_Code.H3_Stream_Creation_Error))

		if round % 2 == 0 {
			_ = quic.reset_stream_with_error(&c.transport, grease, u64(Error_Code.H3_Stream_Creation_Error))
		} else {
			_, _ = quic.write(&c.transport, grease, nil, true)
		}

		held, alive := true, true
		start = time.now()
		for time.since(start) < ABUSE_WAIT && held && alive {
			abuse_drive(c, false)
			listener_step(&server.listener)
			held, alive = abuse_uni_held(&server.listener, grease)
			thread.yield()
		}
		testing.expect(t, alive, "the connection ended")
		testing.expectf(t, !held, "stream %d ended and kept its record", grease)
	}

	answered := false
	testing.expect(t, abuse_get(c, 4, "/"))
	scratch: [256]u8
	start := time.now()
	for time.since(start) < ABUSE_WAIT && !answered {
		abuse_drive(c, false)
		listener_step(&server.listener)
		_, answered, _ = quic.read(&c.transport, 4, scratch[:])
		thread.yield()
	}
	testing.expect(t, answered, "the next request was not answered")
	_, alive := abuse_slot_held(&server.listener, 4)
	testing.expect(t, alive, "the connection ended")
}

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

	head := [?]u8{0x01, 0x80, 0x01, 0x86, 0xa0, 0x00, 0x00, 0xd1}
	n, e := quic.write(&c.transport, 4, head[:], false)
	testing.expect(t, n == len(head) && e == .None)
	response: [512]u8
	got := 0
	fin, stopped := false, false
	start := time.now()
	for time.since(start) < ABUSE_WAIT && !(fin && stopped) {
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

	start := time.now()
	for time.since(start) < ABUSE_WAIT && c.transport.peer_bidi_streams < u64(REQUEST_STREAMS) + 1 {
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
	peer.transport.model.smoothed_rtt = 500 * quic.MICROS
	peer.transport.model.rttvar = 0
	server_ready_enter(peer)
	die(peer, "test close")

	buf: [4096]u8
	lost := false
	for deadline := time.tick_add(time.tick_now(), 100 * time.Millisecond); time.tick_diff(time.tick_now(), deadline) > 0; {
		n, _, e := net.recv_udp(c.socket, buf[:])
		lost ||= e == nil && n > 0
	}
	testing.expect(t, lost, "the server sent no close")
	_, _, closed := quic.peer_close(&c.transport)
	testing.expect(t, !closed)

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

	for deadline := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT); still && time.tick_diff(time.tick_now(), deadline) > 0; {
		listener_step(&server.listener)
		still = false
		for p in server.listener.peers {
			still ||= p != nil
		}
	}
	testing.expect(t, !still, "the closing connection was never freed")
}

abuse_response_rate :: proc(s: ^Server, id: u64) -> (charged: time.Duration, started: bool) {
	for c in s.peers {
		p := live_of(c)

		if p == nil || !p.adopted || p.dead {
			continue
		}
		for slot := p.requests.first; slot != nil; slot = slot.next {
			if slot.id == id {
				return slot.rate.charged, slot.rate.last != 0
			}
		}
	}
	return
}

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
	tick, wall := quic.turn_begin()
	defer quic.turn_end(tick, wall)
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	{
		context.allocator = mem.tracking_allocator(&tracker)
		server_refuse(server, initial[:], client_endpoint, nil, {}, {})
	}
	testing.expectf(t, tracker.total_allocation_count == 0, "a refusal allocated %d times, %d octets", tracker.total_allocation_count, tracker.total_memory_allocated)
	testing.expect_value(t, server.ln.refusals_sent, u64(1))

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
	parsed: quic.Parsed
	parsed_ok := quic.parse_frames(&parsed, plain[:pn])
	testing.expect(t, parsed_ok && parsed.close && !parsed.close_application)
	testing.expect_value(t, parsed.close_error, u64(0x02))

	for i in 0 ..< quic.LISTENER_REFUSAL_BURST {
		other := net.Endpoint{net.IP4_Address{127, 0, 1, u8(i + 1)}, client_endpoint.port}
		server_refuse(server, initial[:], other, nil, {}, {})
	}

	testing.expect_value(t, server.ln.refusals_sent, u64(quic.LISTENER_REFUSAL_BURST))
	testing.expect_value(t, server.ln.refusals_limited, u64(1))
}
