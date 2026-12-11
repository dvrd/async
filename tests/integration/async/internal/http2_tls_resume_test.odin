package async

import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import tls_api "tls"

// An HTTP/2 connection over TLS is resumed for what its socket and its
// requests need, never to look at a socket it has no readiness for: a
// multiplexed burst is served in a few resumes, a connection whose client
// pauses is not resumed until the client sends again, and stepping on within
// a resume never calls a handler that nothing marked.

H2TR_Run :: struct {
	r:        Runtime,
	s:        Server,
	task:     Task,
	begin:    Error,
	port:     int,
	ready:    sync.Sema,
	begun:    bool,
	// The server keeps the slice of certificates: it lives here.
	certs:    [1]^Certificate,
	// Hold each request (.Waiting) and, on the first call, shut the server
	// down with a deadline that passes within that call.
	hold:     bool,
	shut:     bool,
	calls:    int,
	closed:   int,
}

// The resumes of the server's HTTP/2 connections, read under its mutex.
h2tr_resumes :: proc(s: ^Server) -> u64 {
	sync.lock(&s._mutex)
	defer sync.unlock(&s._mutex)
	total: u64
	for conn in s._connections {
		if conn.protocol == .HTTP2 && conn.h2 != nil {
			total += sync.atomic_load(&conn.h2._stats.resumes)
		}
	}
	return total
}

// HEADERS for GET / on stream id, END_HEADERS and END_STREAM: :method GET,
// :scheme https, :path /, :authority a.
h2tr_get :: proc(wire: ^[dynamic]u8, id: u32) {
	block := [?]u8{0x82, 0x87, 0x84, 0x41, 0x01, 'a'}
	header := [9]u8{0, 0, u8(len(block)), 1, 5, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id)}
	append(wire, ..header[:])
	append(wire, ..block[:])
}

// Reads frames until wanted streams ended, the connection ended (GOAWAY) or
// the read failed; returns how many ended and whether a GOAWAY came.
h2tr_read_ends :: proc(conn: ^tls_api.Conn, buffer: ^[dynamic]u8, wanted: int) -> (ended: int, goaway: bool) {
	chunk: [16384]u8
	for ended < wanted {
		at := 0
		for at + 9 <= len(buffer) {
			b := buffer[at:]
			length := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
			if at + 9 + length > len(buffer) {
				break
			}
			if (b[3] == 0 || b[3] == 1) && b[4] & 1 != 0 {
				ended += 1
			}
			if b[3] == 7 {
				goaway = true
			}
			at += 9 + length
		}
		remove_range(buffer, 0, at)
		if ended >= wanted {
			break
		}
		n, error := tls_api.read(conn, chunk[:])
		if error != nil || n <= 0 {
			break
		}
		append(buffer, ..chunk[:n])
	}
	return
}

h2tr_handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
	run := cast(^H2TR_Run)user
	if !run.hold {
		_ = response_text(response, 200, "hello")
		return .Done
	}
	if request_closed(request) {
		run.closed += 1
		return .Done
	}
	run.calls += 1
	if !run.shut {
		run.shut = true
		server_shutdown(&run.s, deadline_after(&run.r, time.Millisecond))
		time.sleep(5 * time.Millisecond)
	}
	return .Waiting
}

h2tr_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^H2TR_Run)data
	if !run.begun {
		run.begun = true
		config := Server_Config {
			endpoint  = {net.IP4_Loopback, 0},
			protocols = {.HTTP1, .HTTP2},
			tls       = Accept_TLS_Config{certificates = run.certs[:]},
		}
		run.begin = server_begin(&run.s, &run.task, config, h2tr_handler, run)
		if run.begin != nil {
			sync.post(&run.ready)
			return .Done
		}
		run.port = server_port(&run.s)
		sync.post(&run.ready)
	}
	return server_resume(&run.s)
}

// Starts the server and a client over TLS with ALPN h2, and sends the preface,
// SETTINGS with a wide initial window, a wide connection window and the
// acknowledgement of the server's SETTINGS. Call h2tr_end after.
h2tr_begin :: proc(t: ^testing.T, run: ^H2TR_Run, conn: ^tls_api.Conn, roots: ^Cert_Pool) -> bool {
	testing.expect(t, init(&run.r, {workers = 1, task_capacity = 256, io_capacity = 512}) == nil)
	testing.expect(t, start(&run.r) == nil)
	run.task = {
		data = run,
		resume = h2tr_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return server_cancel(&(cast(^H2TR_Run)data).s)
		},
		on_done = proc(data: rawptr) {
			server_destroy(&(cast(^H2TR_Run)data).s)
		},
	}
	testing.expect(t, spawn(&run.r, &run.task) == nil)
	if !testing.expect(t, sync.sema_wait_with_timeout(&run.ready, 10 * time.Second), "the server began") ||
	   !testing.expectf(t, run.begin == nil, "server_begin: %v", run.begin) {
		return false
	}
	socket, dialed := net.dial_tcp(net.Endpoint{net.IP4_Loopback, run.port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return false
	}
	assert(net.set_option(socket, .Receive_Timeout, 5 * time.Second) == .None)
	transport := new(net.TCP_Connection)
	transport.socket = socket
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
		next_protos = []string{"h2"},
	}
	if !testing.expect(t, tls_api.client(conn, net.tcp_connection(transport), config) == nil, "the client began") {
		net.close(socket)
		free(transport)
		return false
	}
	handshake := tls_api.handshake_until(conn, time.time_add(time.now(), 5 * time.Second))
	if !testing.expectf(t, handshake == nil, "handshake: %v", handshake) {
		return false
	}
	preface := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	wire: [dynamic]u8
	defer delete(wire)
	append(&wire, ..transmute([]u8)preface)
	append(&wire, ..[]u8{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0x7f, 0xff, 0xff, 0xff})
	append(&wire, ..[]u8{0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7f, 0xff, 0, 0})
	append(&wire, ..[]u8{0, 0, 0, 4, 1, 0, 0, 0, 0})
	_, written := tls_api.write(conn, wire[:])
	return testing.expectf(t, written == nil, "preface: %v", written)
}

h2tr_end :: proc(t: ^testing.T, run: ^H2TR_Run, conn: ^tls_api.Conn) {
	transport := cast(^net.TCP_Connection)conn.transport.data
	tls_api.conn_close(conn)
	free(transport)
	shutdown(&run.r)
	testing.expect(t, join(&run.r) == nil)
	testing.expect(t, destroy(&run.r) == nil)
}

h2tr_credentials :: proc(t: ^testing.T, run: ^H2TR_Run, roots: ^Cert_Pool) -> bool {
	chain := #load("../tests/testdata/credentials/pss-ec-chain.pem")
	store, loaded := certificate_from_pem(chain, #load("../tests/testdata/credentials/p256.pem"), context.allocator)
	if !testing.expectf(t, loaded == nil, "credentials: %v", loaded) {
		return false
	}
	run.certs[0] = store
	if added, roots_error := cert_pool_parse(roots, #load("../tests/testdata/credentials/pss-root.pem")); !added || roots_error != nil {
		testing.expectf(t, false, "the trust roots did not load: %v", roots_error)
		testing.expect(t, certificate_destroy(store) == nil)
		return false
	}
	return true
}

// A burst of 16 multiplexed requests in one write is served in a few
// resumes: the resume steps on while the Stream makes progress and runs the
// engine's leftover work in its next pass, instead of yielding the task each
// time (19 resumes before). A client that pauses leaves the connection
// asleep on its socket.
@(test)
h2_over_tls_serves_a_burst_in_a_few_resumes_and_sleeps_while_idle :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(H2TR_Run)
	defer free(run)
	roots: Cert_Pool
	if !h2tr_credentials(t, run, &roots) {
		return
	}
	defer cert_pool_destroy(&roots)
	defer testing.expect(t, certificate_destroy(run.certs[0]) == nil)
	conn: tls_api.Conn
	if !h2tr_begin(t, run, &conn, &roots) {
		return
	}
	defer h2tr_end(t, run, &conn)
	buffer: [dynamic]u8
	defer delete(buffer)
	wire: [dynamic]u8
	defer delete(wire)
	h2tr_get(&wire, 1)
	_, _ = tls_api.write(&conn, wire[:])
	first, _ := h2tr_read_ends(&conn, &buffer, 1)
	testing.expect_value(t, first, 1)
	time.sleep(100 * time.Millisecond)

	// A pause: nothing comes, and the connection is not resumed.
	paused := h2tr_resumes(&run.s)
	time.sleep(300 * time.Millisecond)
	testing.expect_value(t, h2tr_resumes(&run.s), paused)

	BURST :: 16
	clear(&wire)
	for i in 0 ..< BURST {
		h2tr_get(&wire, u32(3 + 2 * i))
	}
	before := h2tr_resumes(&run.s)
	_, _ = tls_api.write(&conn, wire[:])
	ended, _ := h2tr_read_ends(&conn, &buffer, BURST)
	testing.expect_value(t, ended, BURST)
	time.sleep(100 * time.Millisecond)
	resumes := h2tr_resumes(&run.s) - before
	// The readiness wake for the burst, and a few more for what the socket
	// reports of the writes.
	testing.expectf(t, resumes <= 4, "%d resumes for a burst of %d", resumes, BURST)
}

// Past the shutdown deadline, set and passed inside the handler's own call,
// the held request is reset: stepping on within a resume never calls its
// handler again for nothing, so it is called at most once more before its
// closed call.
@(test)
h2_over_tls_past_the_shutdown_deadline_calls_the_handler_at_most_once_more :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(H2TR_Run)
	defer free(run)
	run.hold = true
	roots: Cert_Pool
	if !h2tr_credentials(t, run, &roots) {
		return
	}
	defer cert_pool_destroy(&roots)
	defer testing.expect(t, certificate_destroy(run.certs[0]) == nil)
	conn: tls_api.Conn
	if !h2tr_begin(t, run, &conn, &roots) {
		return
	}
	defer h2tr_end(t, run, &conn)
	buffer: [dynamic]u8
	defer delete(buffer)
	wire: [dynamic]u8
	defer delete(wire)
	h2tr_get(&wire, 1)
	_, _ = tls_api.write(&conn, wire[:])
	// The reset of the held request, or the connection's end.
	chunk: [4096]u8
	began := time.tick_now()
	for time.tick_since(began) < 5 * time.Second {
		n, error := tls_api.read(&conn, chunk[:])
		if error != nil || n <= 0 {
			break
		}
		if sync.atomic_load(&run.closed) > 0 {
			break
		}
	}
	for sync.atomic_load(&run.closed) == 0 && time.tick_since(began) < 5 * time.Second {
		time.sleep(time.Millisecond)
	}
	testing.expect_value(t, sync.atomic_load(&run.closed), 1)
	// The call that shut down, and at most one more.
	testing.expectf(t, run.calls <= 2, "%d handler calls", run.calls)
}
