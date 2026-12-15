package async_e2e

// Server_Config.max_connections_per_address (plan 082, audit 080 finding F3):
// TCP connections from one address beyond the limit are closed as soon as
// they are accepted; zero, the default, has no such limit.

import "base:runtime"
import "core:log"
import "core:net"
import "core:strings"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import tls "shared:async/tls"

// A GET /hello on socket: true when it was answered 200.
usl_hello :: proc(socket: net.TCP_Socket) -> bool {
	request := "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"
	if _, error := net.send_tcp(socket, transmute([]u8)request); error != nil {
		return false
	}
	buffer: [512]u8
	n, error := net.recv_tcp(socket, buffer[:])
	return error == nil && strings.has_prefix(string(buffer[:n]), "HTTP/1.1 200")
}

// Whether the server closed socket within the receive timeout, without a
// word.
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

// Two connections from 127.0.0.1 are served; a third is closed at once, and
// once one of the two closed a new one is served again. A server without the
// limit serves all three.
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
		// The server retires the closed connection, then admits a new one;
		// 30 s is the hang guard.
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

// Where usl_tls_get stopped short of its request, and why.
USL_TLS_Failure :: struct {
	step:  enum {
		None,
		Handshake,
		Set_Deadline,
	},
	error: tls.Error,
}

// One TLS client's GET /hello on socket, within deadline: whether it was
// answered 200, and the failure of its handshake or of setting the answer's
// deadline after it. No testing calls: it runs on the burst's threads too.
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
	// One deadline for the handshake, the request and the answer.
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

// One client of the burst, on its own thread.
USL_Burst_Client :: struct {
	socket:  net.TCP_Socket,
	roots:   ^async.Cert_Pool,
	served:  bool,
	failure: USL_TLS_Failure,
}

// How long a client of the burst waits for its handshake and answer: a hang
// guard. The last client waits in the listen queue for every handshake ahead
// of it, CAP at a time: the whole burst took up to 47 s with ten sanitized
// runs at once on a host at load 80, 1 s on an idle one.
USL_BURST_GUARD :: 90 * time.Second

// At max_handshakes the server stops accepting instead of closing newcomers:
// a burst of TLS connections eight times the cap, all dialed before any of
// them speaks, waits in the listen queue, and every one completes its
// handshake and its request. Each client speaks on its own thread as soon as
// the burst is dialed, so none sits accepted and silent long enough to be
// evicted (SERVER_HANDSHAKE_EVICT_QUIET) while another is served.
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

// A cap filled by clients that connect and never speak does not keep the held
// accept shut: once they have waited SERVER_HANDSHAKE_EVICT_QUIET, the held
// accept looks again within SERVER_ACCEPT_RETRY, evicts one, and a newcomer
// is served long before the handshake timeout would have freed a slot.
@(test)
server_evicts_silent_handshakes_holding_the_cap_for_a_held_newcomer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	CAP :: 4
	allocator := runtime.heap_allocator()
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, allocator)
	defer free(app, allocator)
	accept := us_tls(app)
	accept.handshake_timeout = 30 * time.Second
	if !us_start(t, app, &r, {tls = accept, protocols = {.HTTP1}, max_handshakes = CAP}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	roots := usl_roots()
	defer usl_roots_destroy(roots)
	silent: [CAP]net.TCP_Socket
	for &c in silent {
		c = usl_dial(app.port)
	}
	defer for c in silent {
		e2e_close_tcp(c)
	}
	started := time.tick_now()
	served, failure := usl_tls_get(usl_dial(app.port), roots, 20 * time.Second)
	took := time.tick_since(started)
	testing.expectf(t, served, "the newcomer was served (failure %v)", failure)
	// The quiet window and one look; the rest is a loaded host's margin,
	// still far below the 30 s handshake timeout.
	bound := async.SERVER_HANDSHAKE_EVICT_QUIET + async.SERVER_ACCEPT_RETRY + 3 * time.Second
	testing.expectf(t, took < bound, "served after %v; bound %v", took, bound)
	log.infof("a newcomer past %d silent handshakes was served after %v", CAP, took)
	us_stop(t, app)
	us_end(t, app)
}

// A P-256 certificate for synthetic.invalid and its key: an ECDSA signature
// costs the server a small part of an RSA-2048 one.
USL_P256_CERT :: #load("../../testdata/credentials/p256-valid.pem")
USL_P256_KEY :: #load("../../testdata/credentials/p256.pem")

// What a TLS handshake and a GET cost on this host now: one, within deadline,
// through a server of its own with the P-256 certificate and no cap reached.
// Zero when that server did not start or did not serve.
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

// A cap filled by clients that sent a complete TLS record and then stalled,
// which eviction never chooses, holds the accept until the handshake timeout
// ends them: the newcomer is served no sooner than that timeout, counted from
// before the stalled clients dialed, and soon after it, not refused.
//
// The newcomer's own handshake has the same timeout, from its admission, and
// the server ends it mid-handshake when it runs out (handshake
// Connection_Closed, nil or Unknown, by where the deadline falls). The server
// signs with a P-256 key, and the timeout is set from what a handshake costs
// on the host at the time (usl_tls_cost), at least 500 ms.
@(test)
server_serves_a_held_newcomer_once_stalled_handshakes_time_out :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	CAP :: 4
	// The newcomer's deadline, which also bounds the measured handshake.
	DEADLINE :: 40 * time.Second
	// The timeout in measured handshakes, and its range.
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
	// The timeout, the wake its freed slot sends, the newcomer's own
	// handshake and a loaded host's margin.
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
	if !us_start(t, app, &r, {tls = accept, protocols = {.HTTP1}, max_handshakes = CAP}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	// One complete handshake record holding the start of a ClientHello that
	// announces 256 bytes: the server waits for the rest.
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
	// Each stalled handshake was accepted after started, so its timeout ends
	// after started + timeout: a newcomer served sooner bypassed the cap.
	testing.expectf(t, took >= timeout, "served after %v, before the stalled handshakes timed out", took)
	testing.expectf(t, took < bound, "served after %v; bound %v", took, bound)
	log.infof("a newcomer past %d stalled handshakes (timeout %v, a handshake %v) was served after %v", CAP, timeout, cost, took)
	us_stop(t, app)
	us_end(t, app)
}
