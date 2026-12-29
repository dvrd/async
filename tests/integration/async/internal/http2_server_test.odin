package async

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "budget"

H2S_BODY :: 8 << 20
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
	hog:      Task,
	holding:  bool,
	released: bool,
}

H2S_REQUEST ::
	"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
	"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x7f\xff\xff\xff" +
	"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\x00\x00" +
	"\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x01a"
H2S_SETTINGS_ACK :: "\x00\x00\x00\x04\x01\x00\x00\x00\x00"

H2S_Client :: struct {
	socket:   net.TCP_Socket,
	buffer:   [dynamic]u8,
	data:     int,
	ended:    bool,
	settings: bool,
	gone:     bool,
	ended_on: u32,
	pong:     bool,
	keep:     bool,
	reset:    u32,
	payload:  [dynamic]u8,
}

h2s_read :: proc(c: ^H2S_Client) {
	chunk: [64 << 10]u8
	n, error := net.recv_tcp(c.socket, chunk[:])
	if error != nil {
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
		case 3:
			c.reset = u32(b[9]) << 24 | u32(b[10]) << 16 | u32(b[11]) << 8 | u32(b[12])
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
	intrinsics.atomic_store(&run.holding, true)
	time.sleep(H2S_HOLD)
	intrinsics.atomic_store(&run.released, true)

	return .Done
}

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
					_ = response_bytes(response, .OK, run.body)
					return .Done
				}
				config := Server_Config {
					endpoint     = {net.IP4_Loopback, 0},
					protocols    = {.HTTP2},
					http2        = {write_timeout = H2S_CLOSE, response_min_rate = -1},
					memory_limit = 32 * H2S_BODY,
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
	began := time.tick_now()
	for !c.settings && !c.gone && time.tick_since(began) < 30 * time.Second {
		h2s_read(&c)
	}
	ack := H2S_SETTINGS_ACK
	_, sent = net.send_tcp(c.socket, transmute([]u8)ack)
	testing.expect(t, c.settings && sent == nil, "acknowledged the server's SETTINGS")

	run.hog = {data = run, resume = h2s_hog_resume}
	testing.expect(t, spawn(&run.r, &run.hog) == nil)
	for !intrinsics.atomic_load(&run.holding) && time.tick_since(began) < 60 * time.Second {
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, intrinsics.atomic_load(&run.holding), "the server's write stalled two ticks")
	for !c.ended && !c.gone && time.tick_since(began) < 90 * time.Second {
		h2s_read(&c)
	}
	testing.expect(t, intrinsics.atomic_load(&run.released), "the client read on after the hold")
	testing.expectf(t, c.ended && !c.gone, "the connection was cut: %d of %d octets, ended %v", c.data, H2S_BODY, c.ended)
	testing.expect_value(t, c.data, H2S_BODY)
}

H2S_SETTINGS_TIMEOUT :: time.Second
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

H2S_PREFACE_SETTINGS :: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
H2S_GET :: "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x01a"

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
					_ = response_bytes(response, .OK, transmute([]u8)string("ok"))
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
	began := time.tick_now()
	for !c.settings && !c.gone && time.tick_since(began) < 30 * time.Second {
		h2s_read(&c)
	}
	testing.expect(t, c.settings, "the server's SETTINGS came")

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
	for !c.ended && !c.gone && time.tick_since(began) < 60 * time.Second {
		h2s_read(&c)
	}
	testing.expectf(t, c.ended && !c.gone, "the connection was cut: answered %v, gone %v", c.ended, c.gone)
	testing.expect_value(t, c.data, 2)
}

H2S_Yield_Run :: struct {
	r:      Runtime,
	s:      Server,
	task:   Task,
	begin:  Error,
	port:   int,
	ready:  sync.Sema,
	begun:  bool,
	limits: H2_Limits,
	stop:   bool,
}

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
					_ = response_bytes(response, .OK, transmute([]u8)string("ok"))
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

H2S_LONG_BODY :: H1_DEFAULT_REQUEST_BYTES + 12345
H2S_SMALL_BODY :: 1234

H2S_Kept_End :: enum {
	Read,
	Reset,
	Close,
}

H2S_Kept_Run :: struct {
	size:     int,
	r:        Runtime,
	s:        Server,
	task:     Task,
	begin:    Error,
	port:     int,
	ready:    sync.Sema,
	begun:    bool,
	answered: bool,
	bodies:   int,
}

h2s_kept_allocator_proc :: proc(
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
	run := cast(^H2S_Kept_Run)data

	if (mode == .Alloc || mode == .Alloc_Non_Zeroed) && size >= run.size && size < run.size + 256 {
		intrinsics.atomic_add(&run.bodies, 1)
	}

	return runtime.heap_allocator_proc(nil, mode, size, alignment, old_memory, old_size, loc)
}

H2S_NO_CREDIT :: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00"
H2S_RESET :: "\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08"

h2s_kept_case :: proc(t: ^testing.T, end: H2S_Kept_End, size := H2S_LONG_BODY) {
	run := new(H2S_Kept_Run)
	run.size = size
	least := max(size / REQUEST_BLOCK_BYTES, 1)
	defer free(run)
	testing.expect(t, init(&run.r, {workers = 1, task_capacity = 16, io_capacity = 32}) == nil)
	testing.expect(t, start(&run.r) == nil)
	run.task = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^H2S_Kept_Run)data
			if !run.begun {
				run.begun = true
				handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
					run := cast(^H2S_Kept_Run)user
					body := make([]u8, run.size + 1, runtime.heap_allocator())
					for &octet, i in body {
						octet = u8('a' + i % 26)
					}
					_ = response_bytes(response, .OK, body[:run.size])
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
					http2     = {allocator = {h2s_kept_allocator_proc, run}},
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
			return server_cancel(&(cast(^H2S_Kept_Run)data).s)
		},
		on_done = proc(data: rawptr) {
			server_destroy(&(cast(^H2S_Kept_Run)data).s)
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
		testing.expect_value(t, len(c.payload), size)
		whole := len(c.payload) == size
		for octet, i in c.payload {
			if octet != u8('a' + i % 26) {
				whole = false
				break
			}
		}
		testing.expect(t, whole, "the body arrived as the handler gave it")
		testing.expect_value(t, intrinsics.atomic_load(&run.bodies), 0)
		testing.expect_value(t, h2s_kept_blocks(run, 0, 0), 0)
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
	for !intrinsics.atomic_load(&run.answered) && time.tick_since(began) < 30 * time.Second {
		h2s_read(&c)
	}
	testing.expect(t, intrinsics.atomic_load(&run.answered), "the handler answered")
	h2s_read(&c)
	testing.expect_value(t, c.data, 0)
	held := h2s_kept_blocks(run, least, least + 2)
	testing.expectf(t, held >= least && held <= least + 2, "an answer of %d octets holds %d blocks", size, held)
	if end == .Reset {
		reset := H2S_RESET
		_, sent = net.send_tcp(c.socket, transmute([]u8)reset)
		testing.expect(t, sent == nil, "reset the stream")
	} else {
		net.close(c.socket)
		closed = true
	}
	for h2s_kept_blocks(run, 0, 0) > 0 && time.tick_since(began) < 30 * time.Second {
		if !closed {
			h2s_read(&c)
		} else {
			time.sleep(time.Millisecond)
		}
	}
	testing.expect_value(t, h2s_kept_blocks(run, 0, 0), 0)
	testing.expect_value(t, intrinsics.atomic_load(&run.bodies), 0)
}

h2s_kept_blocks :: proc(run: ^H2S_Kept_Run, least, most: int) -> int {
	began := time.tick_now()
	for {
		memory := server_memory(&run.s)
		assert(memory.pools[SERVER_POOL_REQUEST_LARGE].used == 0, "an answer took a large block")
		used := memory.pools[SERVER_POOL_REQUEST_BLOCK].used
		if used >= least && used <= most {
			return used
		}
		if time.tick_since(began) > 5 * time.Second {
			return used
		}
		time.sleep(time.Millisecond)
	}
}

@(test)
h2_server_keeps_a_whole_answer_in_the_blocks_of_its_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)

	for size in ([3]int{H2S_SMALL_BODY, 20000, H2S_LONG_BODY}) {
		h2s_kept_case(t, .Read, size)
		h2s_kept_case(t, .Reset, size)
		h2s_kept_case(t, .Close, size)
	}
}

H2S_REFUSED_STREAM :: 7

H2S_Limited_Run :: struct {
	r:        Runtime,
	s:        Server,
	task:     Task,
	scope:    Budget_Scope,
	limits:   Budget_Limits,
	begin:    Error,
	port:     int,
	ready:    sync.Sema,
	begun:    bool,
	requests: int,
}

h2s_limited_case :: proc(t: ^testing.T, limits: Budget_Limits) -> (c: H2S_Client, requests: int) {
	run := new(H2S_Limited_Run)
	defer free(run)
	run.limits = limits
	scope, created := budget.create_root({bytes = 64 << 20, streams = 64, jobs = 64})
	assert(created == .None)
	run.scope = scope
	defer budget.release_scope(&run.scope)
	testing.expect(t, init(&run.r, {workers = 1, task_capacity = 16, io_capacity = 32}) == nil)
	testing.expect(t, start(&run.r) == nil)
	run.task = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^H2S_Limited_Run)data
			if !run.begun {
				run.begun = true
				handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
					intrinsics.atomic_add(&(cast(^H2S_Limited_Run)user).requests, 1)
					_ = response_text(response, .OK, "ok")
					return .Done
				}
				config := Server_Config {
					endpoint  = {net.IP4_Loopback, 0},
					protocols = {.HTTP2},
					scope     = run.scope,
					http2     = {request_limits = run.limits},
				}
				run.begin = server_begin(&run.s, &run.task, config, handler, run)
				run.port = server_port(&run.s) if run.begin == nil else 0
				sync.post(&run.ready)
				if run.begin != nil {
					return .Done
				}
			}
			return server_resume(&run.s)
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return server_cancel(&(cast(^H2S_Limited_Run)data).s)
		},
		on_done = proc(data: rawptr) {
			server_destroy(&(cast(^H2S_Limited_Run)data).s)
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
	began := time.tick_now()
	for !c.ended && c.reset == 0 && !c.gone && time.tick_since(began) < 30 * time.Second {
		h2s_read(&c)
	}
	requests = intrinsics.atomic_load(&run.requests)
	return
}

@(test)
h2_server_holds_each_request_to_its_limits :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	c, requests := h2s_limited_case(t, {bytes = 1})
	testing.expect_value(t, c.reset, H2S_REFUSED_STREAM)
	testing.expect(t, !c.ended && !c.gone, "only the request is refused, not its connection")
	testing.expect_value(t, requests, 0)
	c, requests = h2s_limited_case(t, {bytes = 1 << 20, streams = 4, jobs = 4})
	testing.expect(t, c.ended && c.reset == 0 && !c.gone, "a request within its limits is answered")
	testing.expect_value(t, requests, 1)
}
