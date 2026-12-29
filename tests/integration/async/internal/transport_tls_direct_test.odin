package async

import "core:bytes"
import "core:fmt"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import rt "runtime"
import tls_api "tls"

TD_BIG :: 1 << 20
TD_SHORT_IDLE :: "/short-idle"
TD_END_WAIT :: 30 * time.Second
TD_GUARD :: 5 * time.Minute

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
	short_idle: time.Duration,
	h2:      bool,
	big:     []u8,
}

td_handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
	run := cast(^TD_Run)user
	path := request_path(request)
	if path == TD_SHORT_IDLE {
		request._via.(Server_H1).connection._config.idle_timeout = run.short_idle
	}
	if path == "/big" {
		_ = response_bytes(response, .OK, run.big)
	} else {
		_ = response_text(response, .OK, "hello")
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
		testing.expect(t, sync.sema_wait_with_timeout(&run.ready, TD_GUARD), "the server began") &&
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
	assert(net.set_option(socket, .Receive_Timeout, TD_GUARD) == .None)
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
	handshake := tls_api.handshake_until(conn, time.time_add(time.now(), TD_GUARD))
	return testing.expectf(t, handshake == nil, "handshake: %v", handshake)
}

td_close :: proc(conn: ^tls_api.Conn) {
	transport := cast(^net.TCP_Connection)conn.transport.data
	tls_api.conn_close(conn)
	free(transport)
}

td_close_notify :: proc(t: ^testing.T, conn: ^tls_api.Conn) -> net.TCP_Socket {
	transport := cast(^net.TCP_Connection)conn.transport.data
	socket := transport.socket
	conn.transport.close = proc(data: rawptr) -> net.Network_Error {
		return nil
	}
	testing.expect_value(t, tls_api.conn_close(conn), nil)
	free(transport)
	return socket
}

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

@(test)
tls_direct_large_response_to_a_slow_reader_arrives_whole :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 4 * TD_GUARD)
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

@(test)
tls_direct_close_notify_ends_the_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(TD_Run)
	defer free(run)
	run.idle = time.Hour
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
	socket := td_close_notify(t, &conn)
	defer net.close(socket)
	_, open := td_stats(&run.s)
	for asked := time.tick_now(); open > 0 && time.tick_since(asked) < TD_END_WAIT; {
		time.sleep(10 * time.Millisecond)
		_, open = td_stats(&run.s)
	}
	testing.expect_value(t, open, 0)
}

@(test)
tls_direct_idle_timeout_ends_the_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(TD_Run)
	defer free(run)
	run.idle = time.Hour
	run.short_idle = 300 * time.Millisecond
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
	defer td_close(&conn)
	_, _ = tls_api.write(&conn, transmute([]u8)td_request("/"))
	testing.expect(t, td_read_responses(t, &conn, 1, &bodies))
	td_expect_direct(t, &run.s)
	start := time.tick_now()
	_, _ = tls_api.write(&conn, transmute([]u8)td_request(TD_SHORT_IDLE))
	testing.expect(t, td_read_responses(t, &conn, 1, &bodies))
	testing.expect_value(t, tls_api.set_read_deadline(&conn, time.time_add(time.now(), TD_END_WAIT)), nil)
	chunk: [64]u8
	n, error := tls_api.read(&conn, chunk[:])
	waited := time.tick_since(start)
	testing.expectf(t, n == 0 && error == tls_api.Protocol_Error.Close_Notify, "the server closed the idle connection: %d %v", n, error)
	testing.expectf(t, waited >= run.short_idle, "after %v", waited)
}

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
	refills:   int,
	quiet:     time.Duration,
	quiet_by:  Deadline,
	close_after: time.Duration,
	close_by:  Deadline,
	timer:     i64,
	sent:      int,
	deadlines:      bool,
	wait_first:     bool,
	read_first:     bool,
	received:       bool,
	silent:         bool,
	arrived:        bool,
	noticed:        bool,
	unread:         tls_api.Server_Async_Stats,
	waited:         Error,
	read_started:   bool,
	deadline_error: Error,
	budget_error:   Error,
	write_error:    net.Network_Error,
	written:   int,
	direct:    int,
	tail:      bool,
	behind:    Error,
	first:     Error,
	closed:    Error,
	filled:    sync.Sema,
	finished:  sync.Sema,
	script:    TD_Script,
	stage:     int,
	resumes:   int,
}

TD_Script :: proc(f: ^TD_Filler) -> (result: Resume_Result, over: bool)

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
			if f.script != nil {
				sync.atomic_add(&f.resumes, 1)
				result, over := f.script(f)
				if !over do return result
				stream_abort(&f.stream)
				f.step = .Quiesce
				continue
			}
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
				_ = deadline_after(f.task.runtime, 0)
				_, f.budget_error = stream_write(&f.stream, f.batch[:100], {})
				f.write_error = f.stream._tls.write_error
				f.direct = tls_api_direct_writes(&f.stream)
				sync.post(&f.filled)
				stream_abort(&f.stream)
				f.step = .Quiesce
				continue
			}
			f.stream._tls.room_used = min(int) / 2
			n, error := stream_write(&f.stream, f.batch[f.written % len(f.batch):], {})
			if f.tail && error_is(error, .Pending) {
				if sent := stream_sent(&f.stream); f.quiet > 0 && sent != f.sent {
					f.sent, f.quiet_by = sent, deadline_after(f.task.runtime, f.quiet)
				}
				if f.quiet > 0 && deadline_expired(f.task.runtime, f.quiet_by) {
					f.step = .Close
					continue
				}
				waited := stream_wait(&f.stream, false, true, f.quiet_by)
				if waited == nil || is_timeout(waited) do return .Yield
				if error_is(waited, .Pending) do return .Waiting
				error = waited
			}
			if error != nil {
				f.first = error
				stream_abort(&f.stream)
				f.step = .Quiesce
				continue
			}
			f.written += n
			f.direct = tls_api_direct_writes(&f.stream)
			if stream_tls_sending(&f.stream) || f.written > 64 << 20 {
				if !f.tail {
					f.tail = stream_tls_sending(&f.stream)
					if f.tail {
						_, f.behind = stream_write(&f.stream, f.batch[:10], {})
					}
					sync.post(&f.filled)
				}
				if f.refills > 0 {
					f.refills -= 1
					continue
				}
				f.step = .Close
			}
		case .Close:
			_ = stream_drive(&f.stream)
			if f.close_by == {} {
				f.close_by = deadline_after(f.task.runtime, f.close_after)
			}
			error := stream_close(&f.stream, f.close_by)
			if f.first == nil {
				f.first = error
			}
			if error == .Pending {
				if stream_wait(&f.stream, false, false, {}) == .Pending {
					f.timer = f.task.timer_deadline
					return .Waiting
				}
				return .Yield
			}
			f.closed, f.sent = error, stream_sent(&f.stream)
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

@(test)
tls_direct_close_after_a_partial_write_sends_it_whole_then_close_notify :: proc(t: ^testing.T) {
	td_filler_expect_whole(t, {})
}

@(test)
tls_direct_writer_goes_on_after_each_blocked_write :: proc(t: ^testing.T) {
	td_filler_expect_whole(t, {refills = 16})
}

@(test)
tls_direct_close_ends_at_its_deadline_when_the_peer_reads_nothing :: proc(t: ^testing.T) {
	WAIT :: 200 * time.Millisecond
	td_filler_run(t, {refills = max(int), quiet = WAIT, close_after = WAIT}, proc(t: ^testing.T, f: ^TD_Filler, conn: ^tls_api.Conn) {
		testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 20 * time.Second), "the close ended without its peer")
		testing.expect_value(t, f.closed, Error(.Deadline_Exceeded))
		testing.expect_value(t, f.timer, f.close_by.at)
		received, last := td_filler_drain(t, conn)
		testing.expectf(t, received < f.written, "%d of %d octets arrived after the cut", received, f.written)
		testing.expectf(t, last != tls_api.Error(tls_api.Protocol_Error.Close_Notify), "a cut answer ended cleanly")
		when ODIN_OS == .Linux {
			transport := cast(^net.TCP_Connection)conn.transport.data
			sent, error := net.send_tcp(transport.socket, {0})
			testing.expectf(t, error != nil, "the connection still takes octets: %d", sent)
		}
	})
}

td_filler_expect_whole :: proc(t: ^testing.T, options: TD_Filler_Options) {
	td_filler_run(t, options, proc(t: ^testing.T, f: ^TD_Filler, conn: ^tls_api.Conn) {
		time.sleep(100 * time.Millisecond)
		received, last := td_filler_drain(t, conn)
		testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 20 * time.Second), "the server finished")
		testing.expect_value(t, f.first, General_Error.Pending)
		testing.expect_value(t, f.closed, nil)
		testing.expect_value(t, received, f.written)
		testing.expectf(t, f.sent > f.written, "%d octets sent for %d", f.sent, f.written)
		testing.expectf(t, last == tls_api.Error(tls_api.Protocol_Error.Close_Notify), "the end is close_notify: %v", last)
	})
}

td_filler_drain :: proc(t: ^testing.T, conn: ^tls_api.Conn) -> (received: int, last: tls_api.Error) {
	mismatch := false
	chunk: [16384]u8
	for {
		n, error := tls_api.read(conn, chunk[:])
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
	testing.expect(t, !mismatch, "the octets arrived in order")
	return
}

TD_Filler_Options :: struct {
	refills:     int,
	quiet:       time.Duration,
	close_after: time.Duration,
	script:      TD_Script,
	read_first:  bool,
	silent:      bool,
	noticed:     bool,
}

td_filler_run :: proc(
	t: ^testing.T,
	options: TD_Filler_Options,
	check: proc(t: ^testing.T, f: ^TD_Filler, conn: ^tls_api.Conn),
) {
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
	f.refills, f.quiet = options.refills, options.quiet
	f.script, f.read_first = options.script, options.read_first
	f.silent, f.noticed = options.silent, options.noticed
	f.close_after = options.close_after if options.close_after > 0 else 20 * time.Second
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

	if f.script == nil {
		testing.expect(t, sync.sema_wait_with_timeout(&f.filled, 20 * time.Second), "the server filled the socket")
		testing.expect(t, f.tail, "a direct write was taken only in part")
		testing.expect(t, f.direct > 0, "the writes were direct")
		testing.expect_value(t, f.behind, General_Error.Pending)
	}
	check(t, f, &conn)
	tls_api.conn_close(&conn)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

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

td_socket_fill :: proc(s: ^Stream) {
	junk: [16384]u8
	for full := 0; full < 60; {
		_, failed := rt.write(s._socket, junk[:])
		full = 0 if failed == nil else full + 1
		if full > 0 do time.sleep(5 * time.Millisecond)
	}
	s._tls.room_used = STREAM_TLS_ROOM_BYTES
}

td_expect_stage :: proc(t: ^testing.T, f: ^TD_Filler, stage: int, location := #caller_location) {
	reached := sync.sema_wait_with_timeout(&f.filled, 20 * time.Second)
	testing.expectf(t, reached && f.stage == stage, "the stream is at stage %d, not %d", f.stage, stage, loc = location)
}

td_reach :: proc(f: ^TD_Filler) {
	f.stage += 1
	sync.post(&f.filled)
}

td_no_room_script :: proc(f: ^TD_Filler) -> (Resume_Result, bool) {
	s := &f.stream
	ping: [16]u8

	if f.stage == 0 {
		td_socket_fill(s)
		if !stream_tls_has_room(s) do return .Done, true
		s._refused, s._tls.room_heard = true, 0
		s._tls.room_used = STREAM_TLS_ROOM_BYTES
		if stream_tls_has_room(s) do return .Done, true
	}

	if f.stage > 0 || f.read_first {
		if n, _ := stream_read(s, ping[:], {}); n > 0 {
			f.received = string(ping[:n]) == "ping"
			f.direct = tls_api.server_async_stats(s._tls.server).direct_reads
			td_socket_fill(s)
			s._tls.room_heard = s._bridge.transport.received
		}
	}

	if stream_tls_has_room(s) {
		if f.stage == 2 || f.stage == 1 && f.silent {
			f.written, _ = stream_write(s, f.batch[:TLS_MAX_PLAINTEXT], {})
			return .Done, true
		}
		td_socket_fill(s)
		return .Yield, false
	}

	sealed := tls_api.server_async_stats(s._tls.server).written_records
	_, error := stream_write(s, f.batch[:TLS_MAX_PLAINTEXT], {})
	encrypted := tls_api.server_async_stats(s._tls.server).written_records != sealed
	refused := error_is(error, .Pending) && stream_blocked(s) && !stream_sending(s)
	if !refused || encrypted do return .Done, true
	if !error_is(stream_wait(s, !f.received, true, {}), .Pending) do return .Yield, false
	if f.stage == int(f.received) do td_reach(f)
	return .Waiting, false
}

@(test)
tls_direct_write_without_room_encrypts_nothing_and_waits_for_both_directions :: proc(t: ^testing.T) {
	for variant in 0 ..< 4 {
		options := TD_Filler_Options {
			script     = td_no_room_script,
			read_first = variant & 1 != 0,
			silent     = variant & 2 != 0,
		}
		td_filler_run(t, options, proc(t: ^testing.T, f: ^TD_Filler, conn: ^tls_api.Conn) {
			td_expect_stage(t, f, 1)
			if f.silent {
				td_no_room_drain(t, f, conn)
				return
			}
			_, sent := tls_api.write(conn, transmute([]u8)string("ping"))
			testing.expect_value(t, sent, nil)
			td_expect_stage(t, f, 2)
			testing.expect(t, f.received, "what the client sent was not read while there was no room")
			testing.expect_value(t, f.direct, 1)
			quiet := sync.atomic_load(&f.resumes)
			time.sleep(50 * time.Millisecond)
			again := sync.atomic_load(&f.resumes) - quiet
			testing.expectf(t, again < 10, "a stream without room ran %d times", again)

			td_no_room_drain(t, f, conn)
		})
	}
}

td_no_room_drain :: proc(t: ^testing.T, f: ^TD_Filler, conn: ^tls_api.Conn) {
	socket := (cast(^net.TCP_Connection)conn.transport.data).socket
	piece: [16384]u8
	for !sync.sema_wait_with_timeout(&f.finished, 0) {
		n, failed := net.recv_tcp(socket, piece[:])
		if failed != nil || n == 0 do break
	}
	testing.expect_value(t, f.written, TLS_MAX_PLAINTEXT)
}

td_unwanted_script :: proc(f: ^TD_Filler) -> (Resume_Result, bool) {
	s, t := &f.stream, f.stream._tls
	ping: [16]u8

	if f.stage == 0 {
		parked := error_is(stream_wait(s, true, false, {}), .Pending) && t.read_started
		if !parked do return .Done, true
		f.unread = tls_api.server_async_stats(t.server)
		td_reach(f)
		return .Waiting, false
	}

	if f.stage == 1 {
		if !sync.atomic_load(&f.arrived) do return .Waiting, false
		if f.noticed && rt.wait_socket(s._socket, .Read, {}) == nil {
			s._bridge.transport._readable.taken = true
		}
		idle := error_is(stream_wait(s, false, false, {}), .Pending) && !t.read_started
		stats := tls_api.server_async_stats(t.server)
		untouched := stats.read_records == f.unread.read_records && stats.live_bytes == f.unread.live_bytes
		if !idle || !untouched do return .Done, true
		td_reach(f)
	}

	if f.noticed {
		f.noticed = false
	} else if n, _ := stream_read(s, ping[:], {}); n > 0 {
		f.received = string(ping[:n]) == "ping"
		return .Done, true
	}

	return .Waiting if error_is(stream_wait(s, true, false, {}), .Pending) else .Yield, false
}

@(test)
tls_direct_stream_that_wants_no_input_leaves_it_with_the_system :: proc(t: ^testing.T) {
	for noticed in ([2]bool{ false, true }) {
		options := TD_Filler_Options{ script = td_unwanted_script, noticed = noticed }
		td_filler_run(t, options, proc(t: ^testing.T, f: ^TD_Filler, conn: ^tls_api.Conn) {
			td_expect_stage(t, f, 1)
			_, sent := tls_api.write(conn, transmute([]u8)string("ping"))
			testing.expect_value(t, sent, nil)
			time.sleep(50 * time.Millisecond)
			sync.atomic_store(&f.arrived, true)
			testing.expect_value(t, wake(f.task.runtime, &f.task), true)
			td_expect_stage(t, f, 2)
			testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 20 * time.Second), "the stream waits for what it already has")
			testing.expect(t, f.received, "the input was lost")
		})
	}
}

td_rest_script :: proc(f: ^TD_Filler) -> (Resume_Result, bool) {
	s, t := &f.stream, f.stream._tls
	half: [2]u8
	n, _ := stream_read(s, half[:], {})

	if n == 0 {
		return .Waiting if error_is(stream_wait(s, true, false, {}), .Pending) else .Yield, false
	}

	probe: [1]u8
	_, probed := rt.read(s._socket, probe[:])
	assert(error_is(error_from_runtime(probed), .Pending) && rt.read_would_block(s._socket))
	f.noticed = !stream_read_dry(s)
	rest, _ := stream_read(s, half[:], {})
	f.received = n == 2 && rest == 2 && stream_at_rest(s) && stream_read_dry(s)

	t.server._records_stalled = true
	assert(!stream_at_rest(s) && !stream_read_dry(s))
	assert(stream_drive(s) == nil)
	f.arrived = !tls_api.server_async_records_stalled(t.server)

	return .Done, true
}

@(test)
tls_direct_stream_is_at_rest_only_when_tls_holds_and_awaits_nothing :: proc(t: ^testing.T) {
	td_filler_run(t, { script = td_rest_script }, proc(t: ^testing.T, f: ^TD_Filler, conn: ^tls_api.Conn) {
		_, sent := tls_api.write(conn, transmute([]u8)string("ping"))
		testing.expect_value(t, sent, nil)
		testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 20 * time.Second), "the script never ended")
		testing.expect(t, f.noticed, "a stream is dry while TLS holds half of what came")
		testing.expect(t, f.received, "a stream that gave all it had is not dry")
		testing.expect(t, f.arrived, "a stream that waits for a record does not ask again when it is driven")
	})
}

td_expect_direct :: proc(t: ^testing.T, s: ^Server, location := #caller_location) {
	stats, _ := td_stats(s)
	testing.expectf(t, stats.direct_reads > 0 && stats.direct_writes > 0, "the direct path served: %d reads, %d writes", stats.direct_reads, stats.direct_writes, loc = location)
}
