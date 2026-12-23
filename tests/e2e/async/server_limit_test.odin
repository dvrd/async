package async_e2e

import "base:runtime"
import "core:log"
import "core:net"
import "core:strings"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import tls "shared:async/tls"

usl_hello :: proc(socket: net.TCP_Socket) -> bool {
	request := "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"
	if _, error := net.send_tcp(socket, transmute([]u8)request); error != nil {
		return false
	}
	buffer: [512]u8
	n, error := net.recv_tcp(socket, buffer[:])
	return error == nil && strings.has_prefix(string(buffer[:n]), "HTTP/1.1 200")
}

usl_closed :: proc(socket: net.TCP_Socket) -> bool {
	buffer: [64]u8
	n, error := net.recv_tcp(socket, buffer[:])
	return error == nil && n == 0 || error != nil && error != .Would_Block && error != .Timeout && error != .Interrupted
}

usl_dial :: proc(port: int) -> net.TCP_Socket {
	socket, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(error == nil)
	_ = net.set_option(socket, .Receive_Timeout, 2 * time.Second)
	return socket
}

@(test)
server_limits_connections_per_address :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app: US_App
	if us_start(t, &app, &r, {protocols = {.HTTP1}, max_connections_per_address = 2}) {
		a, b := usl_dial(app.port), usl_dial(app.port)
		testing.expect(t, usl_hello(a), "the first connection was served")
		testing.expect(t, usl_hello(b), "the second connection was served")
		c := usl_dial(app.port)
		closed := usl_closed(c)
		log.infof("a third connection from the address: closed %v", closed)
		testing.expect(t, closed, "the third connection from the address was closed")
		net.close(c)

		e2e_close_tcp(a)
		served := false
		began := time.tick_now()
		for !served && time.tick_since(began) < 30 * time.Second {
			d := usl_dial(app.port)
			served = usl_hello(d)
			e2e_close_tcp(d)
			if !served {
				time.sleep(50 * time.Millisecond)
			}
		}
		testing.expect(t, served, "a new connection was served once one closed")
		e2e_close_tcp(b)
		us_stop(t, &app)
	}
	us_end(t, &app)

	r2: async.Runtime
	us_runtime(&r2)
	open: US_App
	if us_start(t, &open, &r2, {protocols = {.HTTP1}}) {
		sockets: [3]net.TCP_Socket
		for &socket, i in sockets {
			socket = usl_dial(open.port)
			testing.expectf(t, usl_hello(socket), "connection %d served without a per-address limit", i)
		}
		for socket in sockets {
			e2e_close_tcp(socket)
		}
		us_stop(t, &open)
	}
	us_end(t, &open)
}

USL_TLS_Failure :: struct {
	step:  enum {
		None,
		Handshake,
		Set_Deadline,
	},
	error: tls.Error,
}

usl_tls_get :: proc(socket: net.TCP_Socket, roots: ^async.Cert_Pool, deadline: time.Duration) -> (served: bool, failure: USL_TLS_Failure) {
	allocator := runtime.heap_allocator()
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = socket
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	config := tls.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
		next_protos = []string{"http/1.1"},
	}
	assert(tls.client(conn, net.tcp_connection(transport), config, allocator) == nil)
	until := time.time_add(time.now(), deadline)
	if shaken := tls.handshake_until(conn, until); shaken != nil {
		_ = tls.abort(conn)
		return false, {.Handshake, shaken}
	}
	if set := tls.set_deadline(conn, until); set != nil {
		_ = tls.abort(conn)
		return false, {.Set_Deadline, set}
	}
	request := "GET /hello HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	_, _ = tls.write(conn, transmute([]u8)request)
	buffer: [512]u8
	n, _ := tls.read(conn, buffer[:])
	served = strings.has_prefix(string(buffer[:max(n, 0)]), "HTTP/1.1 200")
	_ = tls.conn_close(conn)
	return served, {}
}

usl_roots :: proc(certificate := H3E_CERT) -> ^async.Cert_Pool {
	roots := new(async.Cert_Pool, runtime.heap_allocator())
	added, roots_error := async.cert_pool_parse(roots, certificate)
	assert(added && roots_error == nil)
	return roots
}

usl_roots_destroy :: proc(roots: ^async.Cert_Pool) {
	async.cert_pool_destroy(roots)
	free(roots, runtime.heap_allocator())
}

USL_Burst_Client :: struct {
	socket:  net.TCP_Socket,
	roots:   ^async.Cert_Pool,
	served:  bool,
	failure: USL_TLS_Failure,
}

USL_BURST_GUARD :: 90 * time.Second

@(test)
server_holds_a_tls_burst_past_the_handshake_cap_in_the_listen_queue :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * USL_BURST_GUARD)
	CAP :: 2
	BURST :: 8 * CAP
	allocator := runtime.heap_allocator()
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, allocator)
	defer free(app, allocator)
	if !us_start(t, app, &r, {tls = us_tls(app), protocols = {.HTTP1}, max_handshakes = CAP}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	roots := usl_roots()
	defer usl_roots_destroy(roots)
	clients: [BURST]USL_Burst_Client
	for &c in clients {
		c = {socket = usl_dial(app.port), roots = roots}
	}
	threads: [BURST]^thread.Thread
	for &c, i in clients {
		threads[i] = thread.create_and_start_with_poly_data(&c, proc(c: ^USL_Burst_Client) {
			c.served, c.failure = usl_tls_get(c.socket, c.roots, USL_BURST_GUARD)
		})
	}
	served := 0
	for th, i in threads {
		thread.join(th)
		thread.destroy(th)
		c := clients[i]
		if testing.expectf(t, c.served, "connection %d of %d: served %v, failure %v", i + 1, BURST, c.served, c.failure) {
			served += 1
		}
	}
	testing.expect_value(t, served, BURST)
	us_stop(t, app)
	us_end(t, app)
}

USL_OUT_OF_REACH :: time.Hour

usl_given_up :: proc(sockets: []net.TCP_Socket, guard: time.Duration) -> (closed: int) {
	watched := make([]posix.pollfd, len(sockets), runtime.heap_allocator())
	defer delete(watched, runtime.heap_allocator())

	for socket, i in sockets {
		watched[i] = {fd = posix.FD(socket), events = {.IN}}
	}

	if posix.poll(raw_data(watched), posix.nfds_t(len(watched)), i32(guard / time.Millisecond)) <= 0 {
		return 0
	}

	for w in watched {
		closed += int(w.revents != {})
	}

	return closed
}

@(test)
server_evicts_silent_handshakes_holding_the_cap_for_a_held_newcomer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 3 * USL_BURST_GUARD)
	CAP :: 4
	allocator := runtime.heap_allocator()
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, allocator)
	defer free(app, allocator)
	accept := us_tls(app)
	accept.handshake_timeout = USL_OUT_OF_REACH
	config := async.Server_Config {
		tls                   = accept,
		protocols             = {.HTTP1},
		max_handshakes        = CAP,
		min_handshake_timeout = USL_OUT_OF_REACH,
	}
	if !us_start(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	roots := usl_roots()
	defer usl_roots_destroy(roots)
	started := time.tick_now()
	silent: [CAP]net.TCP_Socket
	for &c in silent {
		c = usl_dial(app.port)
	}
	defer for c in silent {
		e2e_close_tcp(c)
	}
	served, failure := usl_tls_get(usl_dial(app.port), roots, USL_BURST_GUARD)
	took := time.tick_since(started)
	testing.expectf(t, served, "the newcomer was served (failure %v)", failure)
	testing.expectf(
		t,
		took >= async.SERVER_HANDSHAKE_EVICT_QUIET,
		"served after %v, before a handshake had been quiet for %v",
		took,
		async.SERVER_HANDSHAKE_EVICT_QUIET,
	)
	testing.expect_value(t, usl_given_up(silent[:], USL_BURST_GUARD), 1)
	log.infof("a newcomer past %d silent handshakes was served after %v", CAP, took)
	us_stop(t, app)
	us_end(t, app)
}

USL_P256_CERT :: #load("../../testdata/credentials/p256-valid.pem")
USL_P256_KEY :: #load("../../testdata/credentials/p256.pem")

usl_tls_cost :: proc(t: ^testing.T, roots: ^async.Cert_Pool, deadline: time.Duration) -> time.Duration {
	allocator := runtime.heap_allocator()
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, allocator)
	defer free(app, allocator)
	store, store_error := async.certificate_from_pem(USL_P256_CERT, USL_P256_KEY, allocator)
	assert(store_error == nil)
	app.store = store
	cost: time.Duration

	if us_start(t, app, &r, {tls = us_tls(app), protocols = {.HTTP1}}) {
		began := time.tick_now()
		served, _ := usl_tls_get(usl_dial(app.port), roots, deadline)

		if served {
			cost = time.tick_since(began)
		}
	}

	us_stop(t, app)
	us_end(t, app)

	return cost
}

@(test)
server_serves_a_held_newcomer_once_stalled_handshakes_time_out :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	CAP :: 4
	DEADLINE :: 40 * time.Second
	COSTS :: 20
	TIMEOUT_MIN :: 500 * time.Millisecond
	TIMEOUT_MAX :: 10 * time.Second
	allocator := runtime.heap_allocator()
	roots := usl_roots(USL_P256_CERT)
	defer usl_roots_destroy(roots)
	cost := usl_tls_cost(t, roots, DEADLINE)
	if !testing.expect(t, cost > 0, "a handshake was measured") {
		return
	}

	timeout := clamp(COSTS * cost, TIMEOUT_MIN, TIMEOUT_MAX)
	bound := timeout + async.SERVER_ACCEPT_RETRY + 2 * cost + 3 * time.Second
	if !testing.expectf(t, bound < DEADLINE, "a handshake costs %v: the bound %v passes the deadline", cost, bound) {
		return
	}

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, allocator)
	defer free(app, allocator)
	store, store_error := async.certificate_from_pem(USL_P256_CERT, USL_P256_KEY, allocator)
	assert(store_error == nil)
	app.store = store
	accept := us_tls(app)
	accept.handshake_timeout = timeout
	if !us_start(t, app, &r, {tls = accept, protocols = {.HTTP1}, max_handshakes = CAP, min_handshake_timeout = timeout}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	stall := []u8{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x01, 0x00}
	started := time.tick_now()
	stalled: [CAP]net.TCP_Socket
	for &c in stalled {
		c = usl_dial(app.port)
		_, sent := net.send_tcp(c, stall)
		assert(sent == nil)
	}
	defer for c in stalled {
		e2e_close_tcp(c)
	}
	served, failure := usl_tls_get(usl_dial(app.port), roots, DEADLINE)
	took := time.tick_since(started)
	testing.expectf(t, served, "the newcomer was served (failure %v)", failure)
	testing.expectf(t, took >= timeout, "served after %v, before the stalled handshakes timed out", took)
	testing.expectf(t, took < bound, "served after %v; bound %v", took, bound)
	log.infof("a newcomer past %d stalled handshakes (timeout %v, a handshake %v) was served after %v", CAP, timeout, cost, took)
	us_stop(t, app)
	us_end(t, app)
}

@(test)
server_cuts_stalled_handshakes_at_a_full_table_for_a_newcomer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	CAP :: 2
	TIMEOUT :: 40 * time.Second
	LEAST :: 50 * time.Millisecond
	BOUND :: 10 * time.Second
	allocator := runtime.heap_allocator()
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, allocator)
	defer free(app, allocator)
	accept := us_tls(app)
	accept.handshake_timeout = TIMEOUT
	if !us_start(t, app, &r, {tls = accept, protocols = {.HTTP1}, max_handshakes = CAP, min_handshake_timeout = LEAST}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	roots := usl_roots()
	defer usl_roots_destroy(roots)
	stall := []u8{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x01, 0x00}
	stalled: [CAP]net.TCP_Socket
	for &c in stalled {
		c = usl_dial(app.port)
		_, sent := net.send_tcp(c, stall)
		assert(sent == nil)
	}
	defer for c in stalled {
		net.close(c)
	}
	started := time.tick_now()
	served, failure := usl_tls_get(usl_dial(app.port), roots, TIMEOUT)
	took := time.tick_since(started)
	testing.expectf(t, served, "the newcomer was served (failure %v)", failure)
	testing.expectf(t, took < BOUND, "served after %v; the stalled handshakes' own timeout is %v", took, TIMEOUT)
	for c, i in stalled {
		testing.expectf(t, usl_closed(c), "stalled handshake %d was closed", i + 1)
	}
	testing.expect_value(t, async.server_memory(&app.server).handshake_cuts, CAP)
	log.infof("a newcomer past %d stalled handshakes was served after %v", CAP, took)
	us_stop(t, app)
	us_end(t, app)
}
