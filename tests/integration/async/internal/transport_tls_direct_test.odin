package async

import "core:bytes"
import "core:fmt"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import tls_api "tls"

// A TLS server Stream that is open and idle reads and writes its engine
// directly (stream_tls_direct_idle, server_async_read_direct and
// _write_direct): these tests serve HTTP/1.1 and HTTP/2 over TLS through the
// server and check that requests take that path, and that what the
// asynchronous path handles still works around it: pipelined requests, a
// response the client reads slowly, a client KeyUpdate, close_notify, the
// idle timeout and a server shutdown while the connection waits.

TD_BIG :: 1 << 20

TD_Run :: struct {
	r:       Runtime,
	s:       Server,
	task:    Task,
	begin:   Error,
	port:    int,
	ready:   sync.Sema,
	begun:   bool,
	certs:   [1]^Certificate,
	idle:    time.Duration,
	h2:      bool,
	big:     []u8,
}

td_handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
	run := cast(^TD_Run)user
	if request_path(request) == "/big" {
		_ = response_bytes(response, 200, run.big)
	} else {
		_ = response_text(response, 200, "hello")
	}
	return .Done
}

td_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^TD_Run)data
	if !run.begun {
		run.begun = true
		config := Server_Config {
			endpoint  = {net.IP4_Loopback, 0},
			protocols = {.HTTP1, .HTTP2},
			tls       = Accept_TLS_Config{certificates = run.certs[:]},
		}
		if run.idle > 0 {
			config.http1.idle_timeout = run.idle
		}
		run.begin = server_begin(&run.s, &run.task, config, td_handler, run)
		if run.begin == nil {
			run.port = server_port(&run.s)
		}
		sync.post(&run.ready)
		if run.begin != nil {
			return .Done
		}
	}
	return server_resume(&run.s)
}

td_begin :: proc(t: ^testing.T, run: ^TD_Run, roots: ^Cert_Pool) -> bool {
	chain := #load("../tests/testdata/credentials/pss-ec-chain.pem")
	store, loaded := certificate_from_pem(chain, #load("../tests/testdata/credentials/p256.pem"), context.allocator)
	if !testing.expectf(t, loaded == nil, "credentials: %v", loaded) {
		return false
	}
	run.certs[0] = store
	if added, roots_error := cert_pool_parse(roots, #load("../tests/testdata/credentials/pss-root.pem")); !added || roots_error != nil {
		testing.expectf(t, false, "the trust roots did not load: %v", roots_error)
		return false
	}
	run.big = make([]u8, TD_BIG)
	for &b, i in run.big {
		b = u8('a' + i % 26)
	}
	testing.expect(t, init(&run.r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	testing.expect(t, start(&run.r) == nil)
	run.task = {
		data = run,
		resume = td_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return server_cancel(&(cast(^TD_Run)data).s)
		},
		on_done = proc(data: rawptr) {
			server_destroy(&(cast(^TD_Run)data).s)
		},
	}
	testing.expect(t, spawn(&run.r, &run.task) == nil)
	return(
		testing.expect(t, sync.sema_wait_with_timeout(&run.ready, 10 * time.Second), "the server began") &&
		testing.expectf(t, run.begin == nil, "server_begin: %v", run.begin)
	)
}

td_end :: proc(t: ^testing.T, run: ^TD_Run, roots: ^Cert_Pool) {
	shutdown(&run.r)
	testing.expect(t, join(&run.r) == nil)
	testing.expect(t, destroy(&run.r) == nil)
	testing.expect(t, certificate_destroy(run.certs[0]) == nil)
	cert_pool_destroy(roots)
	delete(run.big)
}

td_dial :: proc(t: ^testing.T, run: ^TD_Run, roots: ^Cert_Pool, conn: ^tls_api.Conn, alpn: string) -> bool {
	socket, dialed := net.dial_tcp(net.Endpoint{net.IP4_Loopback, run.port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return false
	}
	assert(net.set_option(socket, .Receive_Timeout, 10 * time.Second) == .None)
	transport := new(net.TCP_Connection)
	transport.socket = socket
	protos := []string{"h2"} if alpn == "h2" else []string{"http/1.1"}
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
		next_protos = protos,
	}
	if !testing.expect(t, tls_api.client(conn, net.tcp_connection(transport), config) == nil) {
		net.close(socket)
		free(transport)
		return false
	}
	handshake := tls_api.handshake_until(conn, time.time_add(time.now(), 5 * time.Second))
	return testing.expectf(t, handshake == nil, "handshake: %v", handshake)
}

td_close :: proc(conn: ^tls_api.Conn) {
	transport := cast(^net.TCP_Connection)conn.transport.data
	tls_api.conn_close(conn)
	free(transport)
}

// The engine's counters summed over the server's TLS connections.
td_stats :: proc(s: ^Server) -> (stats: tls_api.Server_Async_Stats, connections: int) {
	sync.lock(&s._mutex)
	defer sync.unlock(&s._mutex)
	for conn in s._connections {
		if t := conn.stream._tls; t != nil && t.server != nil {
			one := tls_api.server_async_stats(t.server)
			stats.direct_reads += one.direct_reads
			stats.direct_writes += one.direct_writes
			stats.read_records += one.read_records
			stats.written_records += one.written_records
			stats.received_key_updates += one.received_key_updates
			stats.sent_key_updates += one.sent_key_updates
			connections += 1
		}
	}
	return
}

// Reads HTTP/1.1 responses until count of them ended, each by its
// Content-Length, and returns their bodies joined.
td_read_responses :: proc(t: ^testing.T, conn: ^tls_api.Conn, count: int, bodies: ^[dynamic]u8) -> bool {
	buffer: [dynamic]u8
	defer delete(buffer)
	chunk: [16384]u8
	done := 0
	for done < count {
		text := string(buffer[:])
		if end := strings.index(text, "\r\n\r\n"); end >= 0 {
			length := 0
			head := strings.to_lower(text[:end], context.temp_allocator)
			if at := strings.index(head, "content-length: "); at >= 0 {
				rest := head[at + len("content-length: "):]
				for c in rest {
					if c < '0' || c > '9' {
						break
					}
					length = length * 10 + int(c - '0')
				}
			}
			if len(buffer) >= end + 4 + length {
				append(bodies, ..buffer[end + 4:end + 4 + length])
				remove_range(&buffer, 0, end + 4 + length)
				done += 1
				continue
			}
		}
		n, error := tls_api.read(conn, chunk[:])
		if !testing.expectf(t, error == nil && n > 0, "read after %d responses: %v", done, error) {
			return false
		}
		append(&buffer, ..chunk[:n])
	}
	return true
}

td_request :: proc(target: string) -> string {
	return fmt.tprintf("GET %s HTTP/1.1\r\nHost: a\r\n\r\n", target)
}

// Keep-alive requests, one at a time and then pipelined in one record, are
// read and answered directly.
@(test)
tls_direct_serves_keep_alive_and_pipelined_requests :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(TD_Run)
	defer free(run)
	roots: Cert_Pool
	if !td_begin(t, run, &roots) {
		return
	}
	defer td_end(t, run, &roots)
	conn: tls_api.Conn
	if !td_dial(t, run, &roots, &conn, "http/1.1") {
		return
	}
	defer td_close(&conn)
	REQUESTS :: 200
	bodies: [dynamic]u8
	defer delete(bodies)
	for _ in 0 ..< REQUESTS {
		_, _ = tls_api.write(&conn, transmute([]u8)td_request("/"))
		if !td_read_responses(t, &conn, 1, &bodies) {
			return
		}
	}
	testing.expect_value(t, len(bodies), 5 * REQUESTS)
	stats, _ := td_stats(&run.s)
	testing.expectf(t, stats.direct_reads >= REQUESTS, "%d direct reads for %d requests", stats.direct_reads, REQUESTS)
	testing.expectf(t, stats.direct_writes >= REQUESTS, "%d direct writes for %d requests", stats.direct_writes, REQUESTS)

	clear(&bodies)
	pipelined := strings.concatenate({td_request("/"), td_request("/"), td_request("/")}, context.temp_allocator)
	_, _ = tls_api.write(&conn, transmute([]u8)pipelined)
	if td_read_responses(t, &conn, 3, &bodies) {
		testing.expect_value(t, string(bodies[:]), "hellohellohello")
	}
}

// A large response the client does not read at once is more than the socket
// takes: the rest of a direct write goes out through the asynchronous path,
// in order, and the connection takes the direct path again after it.
@(test)
tls_direct_large_response_to_a_slow_reader_arrives_whole :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(TD_Run)
	defer free(run)
	roots: Cert_Pool
	if !td_begin(t, run, &roots) {
		return
	}
	defer td_end(t, run, &roots)
	conn: tls_api.Conn
	if !td_dial(t, run, &roots, &conn, "http/1.1") {
		return
	}
	defer td_close(&conn)
	_, _ = tls_api.write(&conn, transmute([]u8)td_request("/big"))
	time.sleep(300 * time.Millisecond)
	bodies: [dynamic]u8
	defer delete(bodies)
	if !td_read_responses(t, &conn, 1, &bodies) {
		return
	}
	testing.expect_value(t, len(bodies), TD_BIG)
	testing.expect(t, bytes.equal(bodies[:], run.big), "the body arrived in order")
	// While the rest of the response went out through the asynchronous
	// path, the server may have waited for the next request through it too:
	// that request then completes the asynchronous read it submitted, and
	// the one after it is read directly.
	before, _ := td_stats(&run.s)
	clear(&bodies)
	for _ in 0 ..< 2 {
		_, _ = tls_api.write(&conn, transmute([]u8)td_request("/"))
		if !td_read_responses(t, &conn, 1, &bodies) {
			return
		}
	}
	testing.expect_value(t, string(bodies[:]), "hellohello")
	after, _ := td_stats(&run.s)
	testing.expect(t, after.direct_reads > before.direct_reads, "the connection is read directly again")
}

// A client KeyUpdate that asks for ours is answered by the asynchronous path,
// and requests go on directly under the new keys.
@(test)
tls_direct_answers_a_client_key_update :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(TD_Run)
	defer free(run)
	roots: Cert_Pool
	if !td_begin(t, run, &roots) {
		return
	}
	defer td_end(t, run, &roots)
	conn: tls_api.Conn
	if !td_dial(t, run, &roots, &conn, "http/1.1") {
		return
	}
	defer td_close(&conn)
	bodies: [dynamic]u8
	defer delete(bodies)
	_, _ = tls_api.write(&conn, transmute([]u8)td_request("/"))
	testing.expect(t, td_read_responses(t, &conn, 1, &bodies))
	td_expect_direct(t, &run.s)
	testing.expect_value(t, tls_api.application_send_key_update(&conn, .Update_Requested), nil)
	for _ in 0 ..< 5 {
		_, _ = tls_api.write(&conn, transmute([]u8)td_request("/"))
		if !td_read_responses(t, &conn, 1, &bodies) {
			return
		}
	}
	testing.expect_value(t, string(bodies[:]), "hellohellohellohellohellohello")
	stats, _ := td_stats(&run.s)
	testing.expect_value(t, stats.received_key_updates, 1)
	testing.expect_value(t, stats.sent_key_updates, 1)
}

// close_notify ends a connection that waits directly, and the idle timeout
// ends one that waits directly too.
@(test)
tls_direct_close_notify_and_idle_timeout_end_the_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(TD_Run)
	defer free(run)
	run.idle = 300 * time.Millisecond
	roots: Cert_Pool
	if !td_begin(t, run, &roots) {
		return
	}
	defer td_end(t, run, &roots)
	bodies: [dynamic]u8
	defer delete(bodies)

	conn: tls_api.Conn
	if !td_dial(t, run, &roots, &conn, "http/1.1") {
		return
	}
	_, _ = tls_api.write(&conn, transmute([]u8)td_request("/"))
	testing.expect(t, td_read_responses(t, &conn, 1, &bodies))
	td_expect_direct(t, &run.s)
	td_close(&conn)
	for i := 0; i < 200; i += 1 {
		if _, n := td_stats(&run.s); n == 0 {
			break
		}
		time.sleep(10 * time.Millisecond)
	}
	_, open := td_stats(&run.s)
	testing.expect_value(t, open, 0)

	idle: tls_api.Conn
	if !td_dial(t, run, &roots, &idle, "http/1.1") {
		return
	}
	defer td_close(&idle)
	_, _ = tls_api.write(&idle, transmute([]u8)td_request("/"))
	testing.expect(t, td_read_responses(t, &idle, 1, &bodies))
	td_expect_direct(t, &run.s)
	start := time.tick_now()
	chunk: [64]u8
	n, error := tls_api.read(&idle, chunk[:])
	waited := time.tick_since(start)
	testing.expectf(t, n <= 0 && error != nil, "the idle connection ended: %d %v", n, error)
	testing.expectf(t, waited >= 250 * time.Millisecond && waited < 5 * time.Second, "after %v", waited)
}

// A server shutdown ends a connection that waits directly for its next
// request, and the bridge is left with no parked read.
@(test)
tls_direct_shutdown_ends_a_waiting_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(TD_Run)
	defer free(run)
	roots: Cert_Pool
	if !td_begin(t, run, &roots) {
		return
	}
	defer td_end(t, run, &roots)
	conn: tls_api.Conn
	if !td_dial(t, run, &roots, &conn, "http/1.1") {
		return
	}
	defer td_close(&conn)
	bodies: [dynamic]u8
	defer delete(bodies)
	_, _ = tls_api.write(&conn, transmute([]u8)td_request("/"))
	testing.expect(t, td_read_responses(t, &conn, 1, &bodies))
	time.sleep(50 * time.Millisecond)
	td_expect_direct(t, &run.s)
	sync.lock(&run.s._mutex)
	parked := false
	for c in run.s._connections {
		if b := c.stream._bridge; b != nil && b.transport._read_parked {
			parked = true
		}
	}
	sync.unlock(&run.s._mutex)
	testing.expect(t, !parked, "a direct wait leaves no parked read")
	server_shutdown(&run.s, deadline_after(&run.r, time.Second))
	chunk: [64]u8
	n, error := tls_api.read(&conn, chunk[:])
	testing.expectf(t, n <= 0 && error != nil, "the waiting connection ended: %d %v", n, error)
}

// HTTP/2 over TLS takes the direct path too: frames gathered into records
// on the way out, several frames per record on the way in.
@(test)
tls_direct_serves_http2 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(TD_Run)
	defer free(run)
	roots: Cert_Pool
	if !td_begin(t, run, &roots) {
		return
	}
	defer td_end(t, run, &roots)
	conn: tls_api.Conn
	if !td_dial(t, run, &roots, &conn, "h2") {
		return
	}
	defer td_close(&conn)
	wire: [dynamic]u8
	defer delete(wire)
	append(&wire, ..transmute([]u8)string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	append(&wire, ..[]u8{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0x7f, 0xff, 0xff, 0xff})
	append(&wire, ..[]u8{0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7f, 0xff, 0, 0})
	append(&wire, ..[]u8{0, 0, 0, 4, 1, 0, 0, 0, 0})
	for i in 0 ..< 8 {
		h2tr_get(&wire, u32(1 + 2 * i))
	}
	_, _ = tls_api.write(&conn, wire[:])
	buffer: [dynamic]u8
	defer delete(buffer)
	ended, _ := h2tr_read_ends(&conn, &buffer, 8)
	testing.expect_value(t, ended, 8)
	for round in 0 ..< 20 {
		clear(&wire)
		h2tr_get(&wire, u32(17 + 2 * round))
		_, _ = tls_api.write(&conn, wire[:])
		one, _ := h2tr_read_ends(&conn, &buffer, 1)
		if !testing.expect_value(t, one, 1) {
			return
		}
	}
	stats, _ := td_stats(&run.s)
	testing.expectf(t, stats.direct_reads >= 20, "%d direct reads", stats.direct_reads)
	testing.expectf(t, stats.direct_writes >= 20, "%d direct writes", stats.direct_writes)
}

// A task cancelled while its connection waits directly (the runtime stops)
// tears down as before: the runtime joins, and the client sees the end.
@(test)
tls_direct_cancel_during_the_wait_tears_down :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(TD_Run)
	defer free(run)
	roots: Cert_Pool
	if !td_begin(t, run, &roots) {
		return
	}
	conn: tls_api.Conn
	if !td_dial(t, run, &roots, &conn, "http/1.1") {
		td_end(t, run, &roots)
		return
	}
	bodies: [dynamic]u8
	defer delete(bodies)
	_, _ = tls_api.write(&conn, transmute([]u8)td_request("/"))
	testing.expect(t, td_read_responses(t, &conn, 1, &bodies))
	time.sleep(50 * time.Millisecond)
	td_expect_direct(t, &run.s)
	start := time.tick_now()
	shutdown(&run.r)
	testing.expect(t, join(&run.r) == nil)
	testing.expectf(t, time.tick_since(start) < 5 * time.Second, "the runtime joined after %v", time.tick_since(start))
	chunk: [64]u8
	n, error := tls_api.read(&conn, chunk[:])
	testing.expectf(t, n <= 0 && error != nil, "the connection ended: %d %v", n, error)
	td_close(&conn)
	testing.expect(t, destroy(&run.r) == nil)
	testing.expect(t, certificate_destroy(run.certs[0]) == nil)
	cert_pool_destroy(&roots)
	delete(run.big)
}

// A TLS server Stream that writes whole-record batches directly to a client
// that does not read, until the socket takes one only in part, then closes.
TD_Filler :: struct {
	task:      Task,
	socket:    Socket,
	stream:    Stream,
	config:    Accept_TLS_Config,
	step:      enum {
		Begin,
		Handshake,
		Fill,
		Close,
		Quiesce,
		Finished,
	},
	batch:     []u8,
	// Deadlines: a write past its deadline, then one past the bridge's
	// request budget, instead of filling the socket.
	deadlines:      bool,
	// A wait for input before any read, instead of filling the socket.
	wait_first:     bool,
	waited:         Error,
	read_started:   bool,
	deadline_error: Error,
	budget_error:   Error,
	write_error:    net.Network_Error,
	// Plaintext the Stream reported as written, and how the close went.
	written:   int,
	direct:    int,
	tail:      bool,
	// A write behind the tail: Pending, as behind an asynchronous write.
	behind:    Error,
	first:     Error,
	closed:    Error,
	filled:    sync.Sema,
	finished:  sync.Sema,
}

td_filler_resume :: proc(data: rawptr) -> Resume_Result {
	f := cast(^TD_Filler)data
	for {
		switch f.step {
		case .Begin:
			if accept_tls_begin(&f.stream, &f.task, f.socket, f.config) != nil {
				_ = close(f.socket)
				f.step = .Finished
				continue
			}
			f.step = .Handshake
		case .Handshake:
			error := accept_tls_finish(&f.stream)
			if error == .Pending {
				switch accept_tls_wait(&f.stream) {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				case:
				}
				continue
			}
			if error != nil {
				stream_abort(&f.stream)
				f.step = .Quiesce
				continue
			}
			f.step = .Fill
		case .Fill:
			_ = stream_drive(&f.stream)
			if f.wait_first {
				f.waited = stream_wait(&f.stream, true, false, {})
				f.read_started = f.stream._tls.read_started
				sync.post(&f.filled)
				stream_abort(&f.stream)
				f.step = .Quiesce
				continue
			}
			if f.deadlines {
				past := deadline_after(f.task.runtime, 0)
				time.sleep(time.Millisecond)
				_, f.deadline_error = stream_write(&f.stream, f.batch[:100], past)
				budget := deadline_after(f.task.runtime, 20 * time.Millisecond)
				assert(connection_set_request_budget(&f.stream._bridge.executor, budget) == nil)
				time.sleep(40 * time.Millisecond)
				// A fresh clock read, as the next callback's would be: the
				// sleep above is inside this one.
				_ = deadline_after(f.task.runtime, 0)
				_, f.budget_error = stream_write(&f.stream, f.batch[:100], {})
				f.write_error = f.stream._tls.write_error
				f.direct = tls_api_direct_writes(&f.stream)
				sync.post(&f.filled)
				stream_abort(&f.stream)
				f.step = .Quiesce
				continue
			}
			n, error := stream_write(&f.stream, f.batch, {})
			if error != nil {
				f.first = error
				stream_abort(&f.stream)
				f.step = .Quiesce
				continue
			}
			f.written += n
			f.direct = tls_api_direct_writes(&f.stream)
			if stream_tls_sending(&f.stream) || f.written > 64 << 20 {
				f.tail = stream_tls_sending(&f.stream)
				if f.tail {
					_, f.behind = stream_write(&f.stream, f.batch[:10], {})
				}
				sync.post(&f.filled)
				f.step = .Close
			}
		case .Close:
			_ = stream_drive(&f.stream)
			error := stream_close(&f.stream, deadline_after(f.task.runtime, 20 * time.Second))
			if f.first == nil {
				f.first = error
			}
			if error == .Pending {
				if stream_wait(&f.stream, false, false, {}) == .Pending {
					return .Waiting
				}
				return .Yield
			}
			f.closed = error
			f.step = .Quiesce
		case .Quiesce:
			_ = stream_drive(&f.stream)
			if stream_quiescent(&f.stream) {
				stream_destroy(&f.stream)
				f.step = .Finished
				continue
			}
			if stream_wait(&f.stream, false, false, deadline_after(f.task.runtime, 50 * time.Millisecond)) == .Pending {
				return .Waiting
			}
			return .Yield
		case .Finished:
			return .Done
		}
	}
}

tls_api_direct_writes :: proc(s: ^Stream) -> int {
	if t := s._tls; t != nil && t.server != nil {
		return tls_api.server_async_stats(t.server).direct_writes
	}
	return 0
}

// A close after a direct write the socket took only in part waits for the
// rest: the client reads every octet the Stream reported as written, then
// close_notify.
@(test)
tls_direct_close_after_a_partial_write_sends_it_whole_then_close_notify :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	roots: Cert_Pool
	chain := #load("../tests/testdata/credentials/pss-ec-chain.pem")
	store, loaded := certificate_from_pem(chain, #load("../tests/testdata/credentials/p256.pem"), context.allocator)
	if !testing.expectf(t, loaded == nil, "credentials: %v", loaded) {
		return
	}
	defer testing.expect(t, certificate_destroy(store) == nil)
	if added, roots_error := cert_pool_parse(&roots, #load("../tests/testdata/credentials/pss-root.pem")); !added || roots_error != nil {
		testing.expectf(t, false, "roots: %v", roots_error)
		return
	}
	defer cert_pool_destroy(&roots)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(&r) == nil)
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, _ := net.bound_endpoint(listener)
	client, dial_error := net.dial_tcp(endpoint)
	assert(dial_error == nil)
	peer, _, accept_error := net.accept_tcp(listener)
	assert(accept_error == .None)
	net.close(listener)

	f := new(TD_Filler)
	defer free(f)
	certs := [1]^Certificate{ store }
	f.config = {certificates = certs[:]}
	f.batch = make([]u8, 4 * TLS_MAX_PLAINTEXT)
	defer delete(f.batch)
	for &b, i in f.batch {
		b = u8('a' + i % 26)
	}
	f.task = {
		data      = f,
		resume    = td_filler_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			f := cast(^TD_Filler)data
			stream_abort(&f.stream)
			return stream_teardown(&f.stream)
		},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^TD_Filler)data).finished)},
	}
	assert(register(&r, &f.task) == nil)
	adopted: Runtime_Error
	f.socket, adopted = adopt(&r, &f.task, peer)
	assert(adopted == nil)
	assert(wake(&r, &f.task))

	assert(net.set_option(client, .Receive_Timeout, 10 * time.Second) == .None)
	transport := new(net.TCP_Connection)
	defer free(transport)
	transport.socket = client
	conn: tls_api.Conn
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
		next_protos = []string{"http/1.1"},
	}
	testing.expect(t, tls_api.client(&conn, net.tcp_connection(transport), config) == nil)
	handshake := tls_api.handshake_until(&conn, time.time_add(time.now(), 5 * time.Second))
	testing.expectf(t, handshake == nil, "handshake: %v", handshake)

	testing.expect(t, sync.sema_wait_with_timeout(&f.filled, 20 * time.Second), "the server filled the socket")
	testing.expect(t, f.tail, "a direct write was taken only in part")
	testing.expect(t, f.direct > 0, "the writes were direct")
	testing.expect_value(t, f.behind, General_Error.Pending)
	time.sleep(100 * time.Millisecond)

	received := 0
	mismatch := false
	chunk: [16384]u8
	last: tls_api.Error
	for {
		n, error := tls_api.read(&conn, chunk[:])
		for i in 0 ..< max(n, 0) {
			if chunk[i] != u8('a' + (received + i) % (4 * TLS_MAX_PLAINTEXT) % 26) {
				mismatch = true
			}
		}
		received += max(n, 0)
		if error != nil || n <= 0 {
			last = error
			break
		}
	}
	testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 20 * time.Second), "the server finished")
	testing.expect_value(t, f.first, General_Error.Pending)
	testing.expect_value(t, f.closed, nil)
	testing.expect_value(t, received, f.written)
	testing.expect(t, !mismatch, "the octets arrived in order")
	testing.expectf(t, last == tls_api.Error(tls_api.Protocol_Error.Close_Notify), "the end is close_notify: %v", last)
	tls_api.conn_close(&conn)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

// A direct write honours the caller's deadline, as a TCP write does, and a
// write past the bridge's budget fails as a send's timeout, as the
// asynchronous path's write does: nothing is written either time.
@(test)
tls_direct_write_honours_its_deadline_and_the_budget :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	roots: Cert_Pool
	chain := #load("../tests/testdata/credentials/pss-ec-chain.pem")
	store, loaded := certificate_from_pem(chain, #load("../tests/testdata/credentials/p256.pem"), context.allocator)
	if !testing.expectf(t, loaded == nil, "credentials: %v", loaded) {
		return
	}
	defer testing.expect(t, certificate_destroy(store) == nil)
	if added, roots_error := cert_pool_parse(&roots, #load("../tests/testdata/credentials/pss-root.pem")); !added || roots_error != nil {
		testing.expectf(t, false, "roots: %v", roots_error)
		return
	}
	defer cert_pool_destroy(&roots)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(&r) == nil)
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, _ := net.bound_endpoint(listener)
	client, dial_error := net.dial_tcp(endpoint)
	assert(dial_error == nil)
	peer, _, accept_error := net.accept_tcp(listener)
	assert(accept_error == .None)
	net.close(listener)

	f := new(TD_Filler)
	defer free(f)
	certs := [1]^Certificate{ store }
	f.config = {certificates = certs[:]}
	f.deadlines = true
	f.batch = make([]u8, 4 * TLS_MAX_PLAINTEXT)
	defer delete(f.batch)
	for &b, i in f.batch {
		b = u8('a' + i % 26)
	}
	f.task = {
		data      = f,
		resume    = td_filler_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			f := cast(^TD_Filler)data
			stream_abort(&f.stream)
			return stream_teardown(&f.stream)
		},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^TD_Filler)data).finished)},
	}
	assert(register(&r, &f.task) == nil)
	adopted: Runtime_Error
	f.socket, adopted = adopt(&r, &f.task, peer)
	assert(adopted == nil)
	assert(wake(&r, &f.task))

	assert(net.set_option(client, .Receive_Timeout, 10 * time.Second) == .None)
	transport := new(net.TCP_Connection)
	defer free(transport)
	transport.socket = client
	conn: tls_api.Conn
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
		next_protos = []string{"http/1.1"},
	}
	testing.expect(t, tls_api.client(&conn, net.tcp_connection(transport), config) == nil)
	handshake := tls_api.handshake_until(&conn, time.time_add(time.now(), 5 * time.Second))
	testing.expectf(t, handshake == nil, "handshake: %v", handshake)

	testing.expect(t, sync.sema_wait_with_timeout(&f.filled, 20 * time.Second), "the server wrote")
	testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 20 * time.Second), "the server finished")
	testing.expect_value(t, f.deadline_error, General_Error.Deadline_Exceeded)
	testing.expect_value(t, f.budget_error, General_Error.Deadline_Exceeded)
	testing.expect_value(t, f.write_error, net.Network_Error(net.TCP_Send_Error.Timeout))
	testing.expect_value(t, f.direct, 0)
	tls_api.conn_close(&conn)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

// A wait for input with no direct read before it takes the asynchronous
// path: the engine's read is submitted and arms the wait, so the wait is
// Pending, never a direct wait that could miss input a read never drained.
@(test)
tls_direct_wait_before_any_read_takes_the_asynchronous_path :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	roots: Cert_Pool
	chain := #load("../tests/testdata/credentials/pss-ec-chain.pem")
	store, loaded := certificate_from_pem(chain, #load("../tests/testdata/credentials/p256.pem"), context.allocator)
	if !testing.expectf(t, loaded == nil, "credentials: %v", loaded) {
		return
	}
	defer testing.expect(t, certificate_destroy(store) == nil)
	if added, roots_error := cert_pool_parse(&roots, #load("../tests/testdata/credentials/pss-root.pem")); !added || roots_error != nil {
		testing.expectf(t, false, "roots: %v", roots_error)
		return
	}
	defer cert_pool_destroy(&roots)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(&r) == nil)
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, _ := net.bound_endpoint(listener)
	client, dial_error := net.dial_tcp(endpoint)
	assert(dial_error == nil)
	peer, _, accept_error := net.accept_tcp(listener)
	assert(accept_error == .None)
	net.close(listener)

	f := new(TD_Filler)
	defer free(f)
	certs := [1]^Certificate{ store }
	f.config = {certificates = certs[:]}
	f.wait_first = true
	f.batch = make([]u8, 4 * TLS_MAX_PLAINTEXT)
	defer delete(f.batch)
	for &b, i in f.batch {
		b = u8('a' + i % 26)
	}
	f.task = {
		data      = f,
		resume    = td_filler_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			f := cast(^TD_Filler)data
			stream_abort(&f.stream)
			return stream_teardown(&f.stream)
		},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^TD_Filler)data).finished)},
	}
	assert(register(&r, &f.task) == nil)
	adopted: Runtime_Error
	f.socket, adopted = adopt(&r, &f.task, peer)
	assert(adopted == nil)
	assert(wake(&r, &f.task))

	assert(net.set_option(client, .Receive_Timeout, 10 * time.Second) == .None)
	transport := new(net.TCP_Connection)
	defer free(transport)
	transport.socket = client
	conn: tls_api.Conn
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
		next_protos = []string{"http/1.1"},
	}
	testing.expect(t, tls_api.client(&conn, net.tcp_connection(transport), config) == nil)
	handshake := tls_api.handshake_until(&conn, time.time_add(time.now(), 5 * time.Second))
	testing.expectf(t, handshake == nil, "handshake: %v", handshake)

	testing.expect(t, sync.sema_wait_with_timeout(&f.filled, 20 * time.Second), "the server wrote")
	testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 20 * time.Second), "the server finished")
	testing.expect_value(t, f.waited, General_Error.Pending)
	testing.expect(t, f.read_started, "the engine's read was submitted")
	tls_api.conn_close(&conn)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

// The connections take the direct path before the event a test is about:
// what follows happens to a Stream on it.
td_expect_direct :: proc(t: ^testing.T, s: ^Server, location := #caller_location) {
	stats, _ := td_stats(s)
	testing.expectf(t, stats.direct_reads > 0 && stats.direct_writes > 0, "the direct path served: %d reads, %d writes", stats.direct_reads, stats.direct_writes, loc = location)
}
