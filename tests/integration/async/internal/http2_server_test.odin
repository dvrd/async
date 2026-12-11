package async

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

// The write stall's bound on HTTP/2 (close_timeout, which is
// response_timeout) is judged after the pass's write, as the output rate
// is: a client that drained its socket while the server's task was not
// running is not cut for the stall that ended meanwhile.

H2S_BODY :: 32 << 20
// close_timeout: two ticks of the stall and 0.9 s left.
H2S_CLOSE :: 2900 * time.Millisecond
H2S_HOLD :: 5 * time.Second

H2S_Run :: struct {
	r:        Runtime,
	s:        Server,
	task:     Task,
	begin:    Error,
	port:     int,
	ready:    sync.Sema,
	done:     sync.Sema,
	begun:    bool,
	body:     []u8,
	// The hog: it holds the runtime's one worker for H2S_HOLD once the
	// connection's write stall was charged two ticks.
	hog:      Task,
	holding:  bool,
	released: bool,
}

// A GET of / over cleartext HTTP/2 with prior knowledge, its windows wide:
// the preface, SETTINGS_INITIAL_WINDOW_SIZE 2^31-1, a WINDOW_UPDATE of the
// connection by as much, and HEADERS (:method GET, :scheme http, :path /,
// :authority a) with END_HEADERS and END_STREAM.
H2S_REQUEST ::
	"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
	"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x7f\xff\xff\xff" +
	"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\x00\x00" +
	"\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x01a"
H2S_SETTINGS_ACK :: "\x00\x00\x00\x04\x01\x00\x00\x00\x00"

// What the raw client read: DATA octets of stream 1, whether the stream
// ended, and whether the server went (GOAWAY, its end, a failed read).
H2S_Client :: struct {
	socket:   net.TCP_Socket,
	buffer:   [dynamic]u8,
	data:     int,
	ended:    bool,
	settings: bool,
	gone:     bool,
	// The stream whose DATA last ended it, and whether a PING was answered.
	ended_on: u32,
	pong:     bool,
	// With keep, the DATA payloads read, in order.
	keep:     bool,
	payload:  [dynamic]u8,
}

// Reads once and walks the whole frames read.
h2s_read :: proc(c: ^H2S_Client) {
	chunk: [64 << 10]u8
	n, error := net.recv_tcp(c.socket, chunk[:])
	if error != nil {
		// The receive timeout: nothing came in time.
		if error != net.TCP_Recv_Error.Timeout && error != net.TCP_Recv_Error.Would_Block {
			c.gone = true
		}
		return
	}
	if n == 0 {
		c.gone = true
		return
	}
	append(&c.buffer, ..chunk[:n])
	at := 0
	for at + 9 <= len(c.buffer) {
		b := c.buffer[at:]
		length := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
		if at + 9 + length > len(c.buffer) {
			break
		}
		switch b[3] {
		case 0:
			c.data += length
			if c.keep {
				append(&c.payload, ..b[9:9 + length])
			}
			if b[4] & 1 != 0 {
				c.ended = true
				c.ended_on = u32(b[5]) << 24 | u32(b[6]) << 16 | u32(b[7]) << 8 | u32(b[8])
			}
		case 4:
			if b[4] & 1 == 0 {
				c.settings = true
			}
		case 6:
			if b[4] & 1 != 0 {
				c.pong = true
			}
		case 7:
			c.gone = true
		}
		at += 9 + length
	}
	remove_range(&c.buffer, 0, at)
}

h2s_hog_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^H2S_Run)data
	stalled := false
	sync.lock(&run.s._mutex)
	for conn in run.s._connections {
		if conn.protocol == .HTTP2 && conn.serving {
			d := &conn.h2._driver
			stalled = stalled || (d.write_deadline != {} && d.stall.charged >= 2 * time.Second)
		}
	}
	sync.unlock(&run.s._mutex)
	if !stalled {
		return .Yield
	}
	// The stall was charged two ticks, and its next check is 0.9 s on: the
	// worker is held past it, as by a host that does not run the server.
	intrinsics.atomic_store(&run.holding, true)
	time.sleep(H2S_HOLD)
	intrinsics.atomic_store(&run.released, true)

	return .Done
}

// A client stops reading until the server's write stall was charged two of
// its 2.9 s; the server's one worker is then held 5 s, past the stall's
// next check, while the client drains its socket. The late check charges
// one tick, which would pass the bound, but the write that pass makes goes
// through and ends the stall first: the connection is not cut, and the
// client reads the whole response.
@(test)
h2_server_write_stall_spares_a_client_that_drained_while_the_server_was_held :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	run := new(H2S_Run)
	defer free(run)
	run.body = make([]u8, H2S_BODY)
	defer delete(run.body)
	testing.expect(t, init(&run.r, {workers = 1, task_capacity = 16, io_capacity = 32}) == nil)
	testing.expect(t, start(&run.r) == nil)
	run.task = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^H2S_Run)data
			if !run.begun {
				run.begun = true
				handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
					run := cast(^H2S_Run)user
					_ = response_bytes(response, 200, run.body)
					return .Done
				}
				config := Server_Config {
					endpoint  = {net.IP4_Loopback, 0},
					protocols = {.HTTP2},
					http2     = {response_timeout = H2S_CLOSE, response_min_rate = -1},
				}
				run.begin = server_begin(&run.s, &run.task, config, handler, run)
				if run.begin != nil {
					sync.post(&run.ready)
					return .Done
				}
				run.port = server_port(&run.s)
				sync.post(&run.ready)
			}
			return server_resume(&run.s)
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return server_cancel(&(cast(^H2S_Run)data).s)
		},
		on_done = proc(data: rawptr) {
			run := cast(^H2S_Run)data
			server_destroy(&run.s)
			sync.post(&run.done)
		},
	}
	testing.expect(t, spawn(&run.r, &run.task) == nil)
	defer {
		shutdown(&run.r)
		testing.expect(t, join(&run.r) == nil)
		testing.expect(t, destroy(&run.r) == nil)
	}
	if !testing.expect(t, sync.sema_wait_with_timeout(&run.ready, 10 * time.Second), "the server began") ||
	   !testing.expectf(t, run.begin == nil, "server_begin: %v", run.begin) {
		return
	}

	c: H2S_Client
	socket, dialed := net.dial_tcp(net.Endpoint{net.IP4_Loopback, run.port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return
	}
	c.socket = socket
	defer net.close(c.socket)
	defer delete(c.buffer)
	_ = net.set_option(c.socket, .Receive_Timeout, 100 * time.Millisecond)
	request := H2S_REQUEST
	_, sent := net.send_tcp(c.socket, transmute([]u8)request)
	testing.expect(t, sent == nil, "sent the request")
	// Read only until the server's SETTINGS, and acknowledge them; then read
	// nothing more, so the server's writes stall.
	began := time.tick_now()
	for !c.settings && !c.gone && time.tick_since(began) < 30 * time.Second {
		h2s_read(&c)
	}
	ack := H2S_SETTINGS_ACK
	_, sent = net.send_tcp(c.socket, transmute([]u8)ack)
	testing.expect(t, c.settings && sent == nil, "acknowledged the server's SETTINGS")

	run.hog = {data = run, resume = h2s_hog_resume}
	testing.expect(t, spawn(&run.r, &run.hog) == nil)
	// A hang guard: the stall is charged two ticks some 2 s on.
	for !intrinsics.atomic_load(&run.holding) && time.tick_since(began) < 60 * time.Second {
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, intrinsics.atomic_load(&run.holding), "the server's write stalled two ticks")
	// Drain what the sockets hold while the server is held, then read on.
	for !c.ended && !c.gone && time.tick_since(began) < 90 * time.Second {
		h2s_read(&c)
	}
	testing.expect(t, intrinsics.atomic_load(&run.released), "the client read on after the hold")
	testing.expectf(t, c.ended && !c.gone, "the connection was cut: %d of %d octets, ended %v", c.data, H2S_BODY, c.ended)
	testing.expect_value(t, c.data, H2S_BODY)
}

// The connection's deadlines (settings_timeout, idle_timeout, a frame begun
// and not finished) are judged after the pass read the socket, as the
// stream deadlines and the write stall are: a client whose SETTINGS ACK
// arrived while the server's task was not running is not cut for the ACK
// the server had yet to read.

H2S_SETTINGS_TIMEOUT :: time.Second
// The hog holds the worker past the settings deadline.
H2S_SETTINGS_HOLD :: 2 * time.Second

H2S_Settings_Run :: struct {
	r:        Runtime,
	s:        Server,
	task:     Task,
	begin:    Error,
	port:     int,
	ready:    sync.Sema,
	begun:    bool,
	hog:      Task,
	holding:  bool,
	released: bool,
}

// The preface and an empty SETTINGS, and later the request alone: HEADERS
// on stream 1 (:method GET, :scheme http, :path /, :authority a) with
// END_HEADERS and END_STREAM.
H2S_PREFACE_SETTINGS :: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
H2S_GET :: "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x01a"

// A client acknowledges the server's SETTINGS while the server's one worker
// is held past settings_timeout. Once released, the server reads the ACK
// before it judges the settings deadline: the connection stays, and answers
// a request.
@(test)
h2_server_reads_a_settings_ack_before_its_settings_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	run := new(H2S_Settings_Run)
	defer free(run)
	testing.expect(t, init(&run.r, {workers = 1, task_capacity = 16, io_capacity = 32}) == nil)
	testing.expect(t, start(&run.r) == nil)
	run.task = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^H2S_Settings_Run)data
			if !run.begun {
				run.begun = true
				handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
					_ = response_bytes(response, 200, transmute([]u8)string("ok"))
					return .Done
				}
				config := Server_Config {
					endpoint  = {net.IP4_Loopback, 0},
					protocols = {.HTTP2},
					http2     = {settings_timeout = H2S_SETTINGS_TIMEOUT},
				}
				run.begin = server_begin(&run.s, &run.task, config, handler, run)
				if run.begin != nil {
					sync.post(&run.ready)
					return .Done
				}
				run.port = server_port(&run.s)
				sync.post(&run.ready)
			}
			return server_resume(&run.s)
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return server_cancel(&(cast(^H2S_Settings_Run)data).s)
		},
		on_done = proc(data: rawptr) {
			server_destroy(&(cast(^H2S_Settings_Run)data).s)
		},
	}
	testing.expect(t, spawn(&run.r, &run.task) == nil)
	defer {
		shutdown(&run.r)
		testing.expect(t, join(&run.r) == nil)
		testing.expect(t, destroy(&run.r) == nil)
	}
	if !testing.expect(t, sync.sema_wait_with_timeout(&run.ready, 10 * time.Second), "the server began") ||
	   !testing.expectf(t, run.begin == nil, "server_begin: %v", run.begin) {
		return
	}

	c: H2S_Client
	socket, dialed := net.dial_tcp(net.Endpoint{net.IP4_Loopback, run.port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return
	}
	c.socket = socket
	defer net.close(c.socket)
	defer delete(c.buffer)
	_ = net.set_option(c.socket, .Receive_Timeout, 100 * time.Millisecond)
	preface := H2S_PREFACE_SETTINGS
	_, sent := net.send_tcp(c.socket, transmute([]u8)preface)
	testing.expect(t, sent == nil, "sent the preface")
	// The server's SETTINGS: its settings deadline runs from here.
	began := time.tick_now()
	for !c.settings && !c.gone && time.tick_since(began) < 30 * time.Second {
		h2s_read(&c)
	}
	testing.expect(t, c.settings, "the server's SETTINGS came")

	// The worker is held past the settings deadline; the ACK arrives
	// meanwhile.
	run.hog = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^H2S_Settings_Run)data
			intrinsics.atomic_store(&run.holding, true)
			time.sleep(H2S_SETTINGS_HOLD)
			intrinsics.atomic_store(&run.released, true)
			return .Done
		},
	}
	testing.expect(t, spawn(&run.r, &run.hog) == nil)
	for !intrinsics.atomic_load(&run.holding) && time.tick_since(began) < 30 * time.Second {
		time.sleep(time.Millisecond)
	}
	testing.expect(t, intrinsics.atomic_load(&run.holding), "the worker was held")
	ack := H2S_SETTINGS_ACK
	_, sent = net.send_tcp(c.socket, transmute([]u8)ack)
	testing.expect(t, sent == nil, "acknowledged the server's SETTINGS")
	for !intrinsics.atomic_load(&run.released) && time.tick_since(began) < 30 * time.Second {
		time.sleep(time.Millisecond)
	}

	get := H2S_GET
	_, sent = net.send_tcp(c.socket, transmute([]u8)get)
	testing.expect(t, sent == nil, "sent the request")
	// A hang guard: the answer comes once the server runs.
	for !c.ended && !c.gone && time.tick_since(began) < 60 * time.Second {
		h2s_read(&c)
	}
	testing.expectf(t, c.ended && !c.gone, "the connection was cut: answered %v, gone %v", c.ended, c.gone)
	testing.expect_value(t, c.data, 2)
}

// A handler that keeps yielding ends every resume of its connection on a
// yield. What the other streams and the connection queued meanwhile still
// goes out in the pass that ends the resume: another stream's response and
// a PING's answer are not held until the yielding handler finishes, with the
// default output queue and with one too short to ever fill a write.

H2S_Yield_Run :: struct {
	r:      Runtime,
	s:      Server,
	task:   Task,
	begin:  Error,
	port:   int,
	ready:  sync.Sema,
	begun:  bool,
	limits: H2_Limits,
	// The handler of /y yields until stop.
	stop:   bool,
}

// HEADERS on stream 1 for /y (:path /y as a literal) and on stream 3 for /,
// both with END_HEADERS and END_STREAM, then a PING.
H2S_YIELD_REQUESTS ::
	"\x00\x00\x09\x01\x05\x00\x00\x00\x01\x82\x86\x44\x02/y\x41\x01a" +
	"\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x86\x84\x41\x01a" +
	"\x00\x00\x08\x06\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08"

h2s_yield_case :: proc(t: ^testing.T, limits: H2_Limits) {
	run := new(H2S_Yield_Run)
	defer free(run)
	run.limits = limits
	testing.expect(t, init(&run.r, {workers = 1, task_capacity = 16, io_capacity = 32}) == nil)
	testing.expect(t, start(&run.r) == nil)
	run.task = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^H2S_Yield_Run)data
			if !run.begun {
				run.begun = true
				handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
					run := cast(^H2S_Yield_Run)user
					if request_path(request) == "/y" && !intrinsics.atomic_load(&run.stop) {
						return .Yield
					}
					_ = response_bytes(response, 200, transmute([]u8)string("ok"))
					return .Done
				}
				config := Server_Config {
					endpoint  = {net.IP4_Loopback, 0},
					protocols = {.HTTP2},
					http2     = {limits = run.limits},
				}
				run.begin = server_begin(&run.s, &run.task, config, handler, run)
				if run.begin != nil {
					sync.post(&run.ready)
					return .Done
				}
				run.port = server_port(&run.s)
				sync.post(&run.ready)
			}
			return server_resume(&run.s)
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			run := cast(^H2S_Yield_Run)data
			intrinsics.atomic_store(&run.stop, true)
			return server_cancel(&run.s)
		},
		on_done = proc(data: rawptr) {
			server_destroy(&(cast(^H2S_Yield_Run)data).s)
		},
	}
	testing.expect(t, spawn(&run.r, &run.task) == nil)
	defer {
		intrinsics.atomic_store(&run.stop, true)
		shutdown(&run.r)
		testing.expect(t, join(&run.r) == nil)
		testing.expect(t, destroy(&run.r) == nil)
	}
	if !testing.expect(t, sync.sema_wait_with_timeout(&run.ready, 10 * time.Second), "the server began") ||
	   !testing.expectf(t, run.begin == nil, "server_begin: %v", run.begin) {
		return
	}

	c: H2S_Client
	socket, dialed := net.dial_tcp(net.Endpoint{net.IP4_Loopback, run.port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return
	}
	c.socket = socket
	defer net.close(c.socket)
	defer delete(c.buffer)
	_ = net.set_option(c.socket, .Receive_Timeout, 100 * time.Millisecond)
	preface := H2S_PREFACE_SETTINGS + H2S_SETTINGS_ACK + H2S_YIELD_REQUESTS
	_, sent := net.send_tcp(c.socket, transmute([]u8)preface)
	testing.expect(t, sent == nil, "sent the requests")
	// A hang guard: before the fix nothing came while /y yielded.
	began := time.tick_now()
	for (c.ended_on != 3 || !c.pong) && !c.gone && time.tick_since(began) < 10 * time.Second {
		h2s_read(&c)
	}
	testing.expectf(t, !c.gone, "the connection was cut")
	testing.expect_value(t, c.ended_on, u32(3))
	testing.expect(t, c.pong, "the PING was answered")
	testing.expect(t, !intrinsics.atomic_load(&run.stop), "/y still yields")
}

@(test)
h2_server_writes_while_a_handler_keeps_yielding :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	h2s_yield_case(t, {})
	short := H2_SERVER_DEFAULT_LIMITS
	short.control_frames = 8
	h2s_yield_case(t, short)
}

// A body the size of no other allocation of the connection, within one
// frame's payload.
H2S_MOVED_BODY :: 12345

H2S_Moved_End :: enum {
	// The client reads the whole response.
	Read,
	// The client gives no credit, so the body waits in the engine, then resets
	// the stream.
	Reset,
	// The same, then the client closes the connection.
	Close,
}

H2S_Moved_Run :: struct {
	r:        Runtime,
	s:        Server,
	task:     Task,
	begin:    Error,
	port:     int,
	ready:    sync.Sema,
	begun:    bool,
	answered: bool,
	mutex:    sync.Mutex,
	// Allocations the connection made for H2S_MOVED_BODY octets, and those
	// of them not freed yet.
	bodies:   int,
	live:     [dynamic]rawptr,
}

h2s_moved_live :: proc(run: ^H2S_Moved_Run) -> int {
	sync.guard(&run.mutex)
	return len(run.live)
}

h2s_moved_allocator_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	run := cast(^H2S_Moved_Run)data
	result, error := runtime.heap_allocator_proc(nil, mode, size, alignment, old_memory, old_size, loc)
	sync.guard(&run.mutex)
	// The server's load gauge puts a header of its own before each one.
	if (mode == .Alloc || mode == .Alloc_Non_Zeroed) &&
	   error == nil &&
	   size >= H2S_MOVED_BODY &&
	   size < H2S_MOVED_BODY + 256 {
		run.bodies += 1
		append(&run.live, raw_data(result))
	}
	if mode == .Free {
		for pointer, i in run.live {
			if pointer == old_memory {
				unordered_remove(&run.live, i)
				break
			}
		}
	}
	return result, error
}

// The preface, SETTINGS with SETTINGS_INITIAL_WINDOW_SIZE 0, so the stream
// may send no DATA, and the server's SETTINGS acknowledged.
H2S_NO_CREDIT :: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00"
// RST_STREAM on stream 1 with CANCEL.
H2S_RESET :: "\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08"

h2s_moved_case :: proc(t: ^testing.T, end: H2S_Moved_End) {
	run := new(H2S_Moved_Run)
	defer free(run)
	defer delete(run.live)
	testing.expect(t, init(&run.r, {workers = 1, task_capacity = 16, io_capacity = 32}) == nil)
	testing.expect(t, start(&run.r) == nil)
	run.task = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^H2S_Moved_Run)data
			if !run.begun {
				run.begun = true
				handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
					run := cast(^H2S_Moved_Run)user
					body := make([]u8, H2S_MOVED_BODY + 1, runtime.heap_allocator())
					for &octet, i in body {
						octet = u8('a' + i % 26)
					}
					_ = response_bytes(response, 200, body[:H2S_MOVED_BODY])
					for &octet in body {
						octet = 'X'
					}
					delete(body, runtime.heap_allocator())
					intrinsics.atomic_store(&run.answered, true)
					return .Done
				}
				config := Server_Config {
					endpoint  = {net.IP4_Loopback, 0},
					protocols = {.HTTP2},
					http2     = {allocator = {h2s_moved_allocator_proc, run}},
				}
				run.begin = server_begin(&run.s, &run.task, config, handler, run)
				if run.begin != nil {
					sync.post(&run.ready)
					return .Done
				}
				run.port = server_port(&run.s)
				sync.post(&run.ready)
			}
			return server_resume(&run.s)
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return server_cancel(&(cast(^H2S_Moved_Run)data).s)
		},
		on_done = proc(data: rawptr) {
			server_destroy(&(cast(^H2S_Moved_Run)data).s)
		},
	}
	testing.expect(t, spawn(&run.r, &run.task) == nil)
	defer {
		shutdown(&run.r)
		testing.expect(t, join(&run.r) == nil)
		testing.expect(t, destroy(&run.r) == nil)
		testing.expect_value(t, len(run.live), 0)
	}
	if !testing.expect(t, sync.sema_wait_with_timeout(&run.ready, 10 * time.Second), "the server began") ||
	   !testing.expectf(t, run.begin == nil, "server_begin: %v", run.begin) {
		return
	}

	c := H2S_Client {
		keep = true,
	}
	socket, dialed := net.dial_tcp(net.Endpoint{net.IP4_Loopback, run.port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return
	}
	c.socket = socket
	closed := false
	defer if !closed {
		net.close(c.socket)
	}
	defer delete(c.buffer)
	defer delete(c.payload)
	_ = net.set_option(c.socket, .Receive_Timeout, 100 * time.Millisecond)
	began := time.tick_now()
	if end == .Read {
		request := H2S_REQUEST
		_, sent := net.send_tcp(c.socket, transmute([]u8)request)
		testing.expect(t, sent == nil, "sent the request")
		for !c.ended && !c.gone && time.tick_since(began) < 30 * time.Second {
			h2s_read(&c)
		}
		testing.expect(t, c.ended && !c.gone, "the response ended")
		testing.expect(t, intrinsics.atomic_load(&run.answered), "the handler answered")
		testing.expect_value(t, len(c.payload), H2S_MOVED_BODY)
		whole := len(c.payload) == H2S_MOVED_BODY
		for octet, i in c.payload {
			if octet != u8('a' + i % 26) {
				whole = false
				break
			}
		}
		testing.expect(t, whole, "the body arrived as the handler gave it")
		// response_bytes' copy, and no copy of it for the frame.
		testing.expect_value(t, intrinsics.atomic_load(&run.bodies), 1)
		return
	}

	request := H2S_NO_CREDIT + H2S_GET
	_, sent := net.send_tcp(c.socket, transmute([]u8)request)
	testing.expect(t, sent == nil, "sent the request")
	for !c.settings && !c.gone && time.tick_since(began) < 30 * time.Second {
		h2s_read(&c)
	}
	ack := H2S_SETTINGS_ACK
	_, sent = net.send_tcp(c.socket, transmute([]u8)ack)
	testing.expect(t, sent == nil, "acknowledged the server's SETTINGS")
	// The body waits in the engine for credit that never comes.
	for !intrinsics.atomic_load(&run.answered) && time.tick_since(began) < 30 * time.Second {
		h2s_read(&c)
	}
	testing.expect(t, intrinsics.atomic_load(&run.answered), "the handler answered")
	h2s_read(&c)
	testing.expect_value(t, c.data, 0)
	testing.expect_value(t, h2s_moved_live(run), 1)
	if end == .Reset {
		reset := H2S_RESET
		_, sent = net.send_tcp(c.socket, transmute([]u8)reset)
		testing.expect(t, sent == nil, "reset the stream")
	} else {
		net.close(c.socket)
		closed = true
	}
	// The engine frees the body it held, with the stream or the connection.
	for h2s_moved_live(run) > 0 && time.tick_since(began) < 30 * time.Second {
		if !closed {
			h2s_read(&c)
		} else {
			time.sleep(time.Millisecond)
		}
	}
	testing.expect_value(t, h2s_moved_live(run), 0)
	testing.expect_value(t, intrinsics.atomic_load(&run.bodies), 1)
}

// A 12345-octet response fits one DATA frame: response_bytes copies the
// handler's body once, and that copy goes to the engine itself instead of
// being copied again for the frame. The handler fills its own buffer, answers
// from it, then overwrites and frees it at once: the client still reads the
// body as it was when response_bytes was called.
@(test)
h2_server_sends_a_one_frame_body_without_a_second_copy :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	h2s_moved_case(t, .Read)
}

// The engine holds the moved body while the client gives the stream no
// credit, and frees it when the client resets the stream, or closes the
// connection: once, through the allocator it came from, with nothing left.
@(test)
h2_server_frees_a_moved_body_on_reset_and_close :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	h2s_moved_case(t, .Reset)
	h2s_moved_case(t, .Close)
}
