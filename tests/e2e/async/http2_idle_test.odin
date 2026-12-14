package async_e2e

// When an HTTP/2 connection counts as idle (plan 082, audit 080 finding F1):
// the idle timer runs only while no stream is open, and nothing the peer sends
// without opening one re-arms it: not PING, WINDOW_UPDATE, SETTINGS, unknown
// frames, nor the octets of a frame it trickles. A frame or a header block the
// peer began must be whole within settings_timeout, stream or no stream. A
// connection with a request open stays open across keepalive PINGs.

import "base:runtime"
import "core:log"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

// A raw HTTP/2 peer over a socket that waits at most 20 ms per read.
H2I_Raw :: struct {
	socket: net.TCP_Socket,
	input:  [65536]u8,
	have:   int,
	eof:    bool,
	// Frames seen, by type, and the last GOAWAY's and RST_STREAM's error
	// codes.
	frames: [16]int,
	goaway: u32,
	reset:  u32,
	// Streams that ended (END_STREAM) or were reset.
	ended:  [8]u32,
	ends:   int,
	// DATA payload octets received, on any stream.
	data:   int,
}

H2I_PREFACE :: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
// How long a test waits for the server to close or answer: a hang guard,
// past any delay a loaded host puts in, never a measure of its speed.
H2I_HANG_GUARD :: 30 * time.Second
H2I_SETTINGS :: "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
H2I_SETTINGS_ACK :: "\x00\x00\x00\x04\x01\x00\x00\x00\x00"
H2I_PING :: "\x00\x00\x08\x06\x00\x00\x00\x00\x00keepaliv"
H2I_WINDOW_UPDATE :: "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x00\x00\x01"
// The header of an unknown frame type (0xfa) with a 16000-octet payload.
H2I_UNKNOWN_HEAD :: "\x00\x3e\x80\xfa\x00\x00\x00\x00\x00"

h2i_dial :: proc(port: int) -> ^H2I_Raw {
	p := new(H2I_Raw, runtime.heap_allocator())
	socket, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(error == nil)
	p.socket = socket
	_ = net.set_option(socket, .Receive_Timeout, 20 * time.Millisecond)
	return p
}

h2i_close :: proc(p: ^H2I_Raw) {
	e2e_close_tcp(p.socket)
	free(p, runtime.heap_allocator())
}

h2i_send :: proc(p: ^H2I_Raw, bytes: string) -> bool {
	sent, error := net.send_tcp(p.socket, transmute([]u8)bytes)
	return error == nil && sent == len(bytes)
}

// Reads for up to 20 ms, then takes every whole frame: ACKs SETTINGS, counts
// the rest. The octets read.
h2i_pump :: proc(p: ^H2I_Raw) -> (read: int) {
	if !p.eof && p.have < len(p.input) {
		n, error := net.recv_tcp(p.socket, p.input[p.have:])
		switch {
		case error == nil && n == 0:
			p.eof = true
		case error == nil:
			p.have += n
			read = n
		case error != .Would_Block && error != .Timeout && error != .Interrupted:
			p.eof = true
		}
	}
	for p.have >= 9 {
		length := int(p.input[0]) << 16 | int(p.input[1]) << 8 | int(p.input[2])
		if p.have < 9 + length {
			break
		}
		kind, flags := p.input[3], p.input[4]
		stream := (u32(p.input[5]) & 0x7f) << 24 | u32(p.input[6]) << 16 | u32(p.input[7]) << 8 | u32(p.input[8])
		if int(kind) < len(p.frames) {
			p.frames[kind] += 1
		}
		if kind == 0 {
			p.data += length
		}
		switch {
		case kind == 4 && flags & 1 == 0:
			_ = h2i_send(p, H2I_SETTINGS_ACK)
		case kind == 7 && length >= 8:
			p.goaway = u32(p.input[13]) << 24 | u32(p.input[14]) << 16 | u32(p.input[15]) << 8 | u32(p.input[16])
		case kind == 3 && length == 4:
			p.reset = u32(p.input[9]) << 24 | u32(p.input[10]) << 16 | u32(p.input[11]) << 8 | u32(p.input[12])
			if p.ends < len(p.ended) {
				p.ended[p.ends] = stream
				p.ends += 1
			}
		case stream != 0 && (kind == 3 || (kind == 0 || kind == 1) && flags & 1 != 0):
			if p.ends < len(p.ended) {
				p.ended[p.ends] = stream
				p.ends += 1
			}
		}
		copy(p.input[:], p.input[9 + length:p.have])
		p.have -= 9 + length
	}
	return
}

// Pumps until the server closed or for d, whichever is first; true when it
// closed.
h2i_pump_for :: proc(p: ^H2I_Raw, d: time.Duration) -> bool {
	began := time.tick_now()
	for !p.eof && time.tick_since(began) < d {
		h2i_pump(p)
	}
	return p.eof
}

h2i_ended :: proc(p: ^H2I_Raw, stream: u32) -> bool {
	for id in p.ended[:p.ends] {
		if id == stream {
			return true
		}
	}
	return false
}

// HEADERS (END_STREAM | END_HEADERS, or neither header flag when partial)
// for GET path on stream id: the block, and the frame.
h2i_get :: proc(id: u32, path: string, end_headers := true) -> string {
	block := make([dynamic]u8, context.temp_allocator)
	append(&block, 0x82, 0x86, 0x04, u8(len(path)))
	append(&block, ..transmute([]u8)path)
	append(&block, 0x01, 0x09)
	append(&block, ..transmute([]u8)string("localhost"))
	frame := make([dynamic]u8, context.temp_allocator)
	append(&frame, 0, 0, u8(len(block)), 0x01, 0x05 if end_headers else 0x01)
	append(&frame, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
	append(&frame, ..block[:])
	return string(frame[:])
}

// Sends one octet of tail every interval for d, or until the server closed;
// the octets sent.
h2i_trickle :: proc(p: ^H2I_Raw, tail: string, interval, d: time.Duration) -> int {
	began := time.tick_now()
	last := began
	sent := 0
	for !p.eof && time.tick_since(began) < d {
		h2i_pump(p)
		if time.tick_since(last) >= interval && sent < len(tail) {
			last = time.tick_now()
			if h2i_send(p, tail[sent:sent + 1]) {
				sent += 1
			}
		}
	}
	return sent
}

// Probe A of audit 080: with no request open, a peer that sends a 13-octet
// WINDOW_UPDATE, or a PING, every half idle period kept the connection open
// for as long as it liked; now it closes one idle period after the preface,
// with GOAWAY, as a silent peer's does. A client that wants a warm idle
// connection gets the idle timeout, PINGs or not, as from Go's server.
@(test)
h2_server_idle_ignores_frames_without_a_stream :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {idle_timeout = time.Second})

	kinds := [3]string{"", H2I_WINDOW_UPDATE, H2I_PING}
	names := [3]string{"silent", "WINDOW_UPDATE", "PING"}
	for frame, i in kinds {
		p := h2i_dial(app.port)
		assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS))
		began := time.tick_now()
		last := began
		sent := 0
		// A hang guard. Frames every 400 ms of a 1 s idle period would keep
		// a connection whose timer they restart open for good, so a close
		// within it is the idle timeout's however late it came.
		for !p.eof && time.tick_since(began) < H2I_HANG_GUARD {
			h2i_pump(p)
			if frame != "" && time.tick_since(last) >= 400 * time.Millisecond {
				last = time.tick_now()
				if h2i_send(p, frame) {
					sent += 1
				}
			}
		}
		held := time.tick_since(began)
		log.infof("%s peer: closed %v after %v, %d frames sent, GOAWAY %d", names[i], p.eof, held, sent, p.frames[7])
		testing.expectf(t, p.eof, "the %s peer's connection closed at its idle timeout (%v)", names[i], held)
		testing.expectf(t, p.frames[7] == 1 && p.goaway == 0, "the %s peer got one GOAWAY NO_ERROR", names[i])
		h2i_close(p)
	}

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// Probe A's partial frame, and a header block left open: octets of a frame
// that never completes kept the connection open, each re-arming the idle
// timer. An unknown frame of 16000 octets sent one octet at a time, and a
// HEADERS without END_HEADERS followed by a CONTINUATION trickled the same
// way, now end at the idle timeout.
@(test)
h2_server_idle_ignores_a_trickled_frame :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {idle_timeout = time.Second})

	tail := make([]u8, 200, context.temp_allocator)
	for &c in tail {
		c = 'x'
	}
	// A CONTINUATION of stream 1 with 100 octets that never all come.
	continuation := "\x00\x00\x64\x09\x04\x00\x00\x00\x01"
	heads := [2]string{H2I_UNKNOWN_HEAD, strings.concatenate({h2i_get(1, "/hello", false), continuation}, context.temp_allocator)}
	names := [2]string{"unknown frame", "header block"}
	for head, i in heads {
		p := h2i_dial(app.port)
		assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS))
		for _ in 0 ..< 5 {
			h2i_pump(p)
		}
		assert(h2i_send(p, head))
		began := time.tick_now()
		// The 200 octets last 40 s, past the hang guard: a timer each octet
		// restarted would never fire within it.
		octets := h2i_trickle(p, string(tail), 200 * time.Millisecond, H2I_HANG_GUARD)
		held := time.tick_since(began)
		log.infof("%s trickled: closed %v after %v, %d octets", names[i], p.eof, held, octets)
		testing.expectf(t, p.eof && octets < len(tail), "a trickled %s ended at the idle timeout (%v)", names[i], held)
		h2i_close(p)
	}

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// A frame the peer began must be whole within settings_timeout even while a
// request is open: a peer with a request held open by its handler that
// trickles an unknown frame is closed then, not at the request's own timeout.
// The request's timeout is past the hang guard, and the open request stops
// the idle timer, so settings_timeout is the only bound that can close the
// connection within it.
@(test)
h2_server_ends_a_trickled_frame_beside_an_open_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {idle_timeout = time.Second, settings_timeout = time.Second, response_timeout = 10 * time.Minute})

	tail := make([]u8, 200, context.temp_allocator)
	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS) && h2i_send(p, h2i_get(1, "/hold")))
	h2i_pump_for(p, 300 * time.Millisecond)
	assert(h2i_send(p, H2I_UNKNOWN_HEAD))
	began := time.tick_now()
	octets := h2i_trickle(p, string(tail), 200 * time.Millisecond, H2I_HANG_GUARD)
	held := time.tick_since(began)
	log.infof("a frame trickled beside /hold: closed %v after %v, %d octets", p.eof, held, octets)
	testing.expectf(t, p.eof && octets < len(tail), "the trickled frame ended the connection at settings_timeout (%v)", held)
	h2i_close(p)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// A connection whose request is still running stays open past the idle
// timeout while the client sends keepalive PINGs, and each is answered; the
// request then completes on it.
@(test)
h2_server_keepalive_pings_beside_a_long_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {idle_timeout = time.Second, settings_timeout = time.Second, response_timeout = 20 * time.Second})

	p := h2i_dial(app.port)
	// /hold is never answered: its stream stays open.
	assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS) && h2i_send(p, h2i_get(1, "/hold")))
	began := time.tick_now()
	last := began
	pings := 0
	for !p.eof && time.tick_since(began) < 4 * time.Second {
		h2i_pump(p)
		if time.tick_since(last) >= 400 * time.Millisecond {
			last = time.tick_now()
			if h2i_send(p, H2I_PING) {
				pings += 1
			}
		}
	}
	// The answers to the last PINGs may still be on their way: wait for
	// them (a hang guard; a close stops the wait).
	waited := time.tick_now()
	for !p.eof && p.frames[6] < pings && time.tick_since(waited) < H2I_HANG_GUARD {
		h2i_pump(p)
	}
	acks := p.frames[6]
	log.infof("PINGs beside /hold: open %v after %v, %d PINGs, %d answers", !p.eof, time.tick_since(began), pings, acks)
	testing.expect(t, !p.eof, "the connection with a request open stayed open")
	testing.expectf(t, acks == pings && acks > 0, "the PINGs were answered (%d of %d)", acks, pings)
	assert(h2i_send(p, h2i_get(3, "/hello")))
	began = time.tick_now()
	for !p.eof && !h2i_ended(p, 3) && time.tick_since(began) < H2I_HANG_GUARD {
		h2i_pump(p)
	}
	testing.expect(t, h2i_ended(p, 3), "a request on the kept connection was answered")
	h2i_close(p)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// A hostile server for h2_client_ends_a_trickled_frame: it answers the
// client's preface with its SETTINGS and an ACK, then trickles a frame it
// never finishes, one octet every 200 ms, until the client closed.
H2I_Hostile :: struct {
	listener: net.TCP_Socket,
	port:     int,
	octets:   int,
	closed:   bool,
	done:     sync.Sema,
}

h2i_hostile_serve :: proc(h: ^H2I_Hostile) {
	defer sync.post(&h.done)
	socket, _, error := e2e_accept_tcp(h.listener)
	if error != nil {
		return
	}
	defer e2e_close_tcp(socket)
	_ = net.set_option(socket, .Receive_Timeout, 20 * time.Millisecond)
	buffer: [4096]u8
	have := 0
	began := time.tick_now()
	// The client preface and its SETTINGS frame.
	for have < 24 + 9 && time.tick_since(began) < 5 * time.Second {
		n, e := net.recv_tcp(socket, buffer[have:])
		if e == nil && n > 0 {
			have += n
		}
	}
	reply := H2I_SETTINGS + H2I_SETTINGS_ACK + H2I_UNKNOWN_HEAD
	_, _ = net.send_tcp(socket, transmute([]u8)string(reply))
	last := time.tick_now()
	for time.tick_since(began) < 8 * time.Second {
		n, e := net.recv_tcp(socket, buffer[:])
		if e == nil && n == 0 || e != nil && e != .Would_Block && e != .Timeout && e != .Interrupted {
			h.closed = true
			return
		}
		if time.tick_since(last) >= 200 * time.Millisecond {
			last = time.tick_now()
			if _, sent := net.send_tcp(socket, transmute([]u8)string("x")); sent == nil {
				h.octets += 1
			}
		}
	}
}

// The client facade against a hostile server (finding F1's client side): a
// frame the server began and trickles one octet at a time held the client's
// connection for as long as the server liked; it now fails with .Timeout at
// settings_timeout from the frame's first octet.
@(test)
h2_client_ends_a_trickled_frame :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	hostile := new(H2I_Hostile, runtime.heap_allocator())
	defer free(hostile, runtime.heap_allocator())
	hostile.listener, hostile.port = loopback_listener()
	server := thread.create_and_start_with_poly_data(hostile, h2i_hostile_serve)

	h := new(H2C, runtime.heap_allocator())
	defer free(h, runtime.heap_allocator())
	began := time.tick_now()
	step := proc(h: ^H2C) -> bool {return false}
	retired := h2c_run(t, &r, h, hostile.port, {settings_timeout = time.Second}, step, nil, 5 * time.Second)
	held := time.tick_since(began)
	log.infof("the client against a trickled frame: retired %v after %v, failure %v", retired, held, h.final.failure)
	testing.expect(t, retired, "the client closed the connection")
	testing.expect_value(t, h.final.failure, async.Error(.Deadline_Exceeded))

	sync.sema_wait(&hostile.done)
	thread.destroy(server)
	net.close(hostile.listener)
	testing.expect(t, hostile.closed, "the server saw the client close")
	end_runtime(t, &r)
}

// The idle timer starts again when the last open stream ends, not only after
// the preface: a GET of /slow, answered a second and a half after it
// arrived, is answered whole although the one-second idle period from the
// preface passed meanwhile, and the connection then stays open one more idle
// period before its GOAWAY(NO_ERROR) and close. Measured on the client from
// before its send, the close comes no sooner than the answer's wait and the
// idle period, as the server counts both from later; a timer counted from the
// preface would close at the answer. The pumps' limits are hang guards.
@(test)
h2_server_idle_timeout_runs_from_the_last_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	app.slow_pause = 1500 * time.Millisecond
	h2e_app_start(&app, &r, {idle_timeout = time.Second})

	p := h2i_dial(app.port)
	sent := time.tick_now()
	assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS) && h2i_send(p, h2i_get(1, "/slow")))
	for !h2i_ended(p, 1) && !p.eof && time.tick_since(sent) < H2I_HANG_GUARD {
		h2i_pump(p)
	}
	testing.expectf(t, h2i_ended(p, 1) && p.data == 5, "the request was answered: %d octets", p.data)
	h2i_pump_for(p, H2I_HANG_GUARD)
	held := time.tick_since(sent)
	testing.expectf(t, p.eof && held >= app.slow_pause + time.Second, "closed %v, %v after the send", p.eof, held)
	testing.expectf(t, p.frames[7] == 1 && p.goaway == 0, "one GOAWAY NO_ERROR: %d, code %d", p.frames[7], p.goaway)
	h2i_close(p)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// max_connection_duration holds for a connection that never sends a request:
// a peer that sends its preface and stays silent, well inside idle_timeout,
// gets GOAWAY(NO_ERROR) and the close at the bound. The bound runs from the
// server's begin, after the accept, so it is measured from before the dial;
// the 5 s pump is the hang guard.
@(test)
h2_server_max_connection_duration_without_a_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {idle_timeout = 10 * time.Second, max_connection_duration = 200 * time.Millisecond})

	began := time.tick_now()
	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS))
	h2i_pump_for(p, 5 * time.Second)
	held := time.tick_since(began)
	testing.expectf(t, p.eof && held >= 200 * time.Millisecond, "closed %v after %v", p.eof, held)
	testing.expectf(t, p.frames[7] >= 1 && p.goaway == 0, "GOAWAY NO_ERROR: %d, code %d", p.frames[7], p.goaway)
	h2i_close(p)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// A header block larger than the decoder's initial wire (hpack.STAGE_INITIAL)
// that spans HEADERS and CONTINUATION, sent apart so the server reads them in
// separate passes: the decoder keeps the block's octets across the read
// boundary while its wire grows, and the request is served. Twice, so the
// second block finds the wire settled back after the first.
@(test)
h2_server_decodes_a_large_header_block_split_across_frames_and_reads :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {idle_timeout = time.Minute})
	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS))
	h2i_pump_for(p, 100 * time.Millisecond)

	for id in ([]u32{1, 3}) {
		// :method GET, :scheme http, :path /hello, :authority localhost, then
		// 24 literal fields without indexing of 100 octets each: about 2.6 KiB.
		block := make([dynamic]u8, context.temp_allocator)
		append(&block, 0x82, 0x86, 0x04, 6)
		append(&block, ..transmute([]u8)string("/hello"))
		append(&block, 0x01, 9)
		append(&block, ..transmute([]u8)string("localhost"))
		for i in 0 ..< 24 {
			append(&block, 0x00, 8)
			append(&block, 'x', '-', 'p', 'a', 'd', '-', u8('a' + i / 10), u8('a' + i % 10))
			append(&block, 100)
			for _ in 0 ..< 100 {
				append(&block, 'v')
			}
		}
		half := len(block) / 2
		first := make([dynamic]u8, context.temp_allocator)
		append(&first, u8(half >> 16), u8(half >> 8), u8(half), 0x01, 0x01)
		append(&first, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
		append(&first, ..block[:half])
		rest := len(block) - half
		second := make([dynamic]u8, context.temp_allocator)
		append(&second, u8(rest >> 16), u8(rest >> 8), u8(rest), 0x09, 0x04)
		append(&second, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
		append(&second, ..block[half:])
		assert(h2i_send(p, string(first[:])))
		// The server reads and feeds the first half on its own.
		h2i_pump_for(p, 200 * time.Millisecond)
		testing.expectf(t, !p.eof && p.frames[7] == 0, "the connection is open mid-block on stream %d", id)
		assert(h2i_send(p, string(second[:])))
		began := time.tick_now()
		for !h2i_ended(p, id) && !p.eof && time.tick_since(began) < H2I_HANG_GUARD {
			h2i_pump(p)
		}
		testing.expectf(t, h2i_ended(p, id) && p.reset == 0, "stream %d answered (reset %d)", id, p.reset)
	}
	testing.expect_value(t, p.frames[7], 0)
	h2i_close(p)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}
