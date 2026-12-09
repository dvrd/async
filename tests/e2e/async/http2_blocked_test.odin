package async_e2e

// A connection whose only pending work is output the peer does not read
// (plan 084, Saba's note on the facade's progress rule): the server queued
// frames, the socket is full, and nothing else can change until the peer
// reads. The connection waits for the socket to drain; it does not take pass
// after pass, resume after resume.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

// HEADERS (END_HEADERS) for POST path on stream id.
h2b_post :: proc(id: u32, path: string) -> string {
	block := make([dynamic]u8, context.temp_allocator)
	append(&block, 0x83, 0x86, 0x04, u8(len(path)))
	append(&block, ..transmute([]u8)path)
	append(&block, 0x01, 0x09)
	append(&block, ..transmute([]u8)string("localhost"))
	frame := make([dynamic]u8, context.temp_allocator)
	append(&frame, 0, 0, u8(len(block)), 0x01, 0x04)
	append(&frame, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
	append(&frame, ..block[:])
	return string(frame[:])
}

// A DATA frame on stream id, with END_STREAM when end.
h2b_data :: proc(id: u32, payload: []u8, end := false) -> string {
	frame := make([dynamic]u8, context.temp_allocator)
	n := len(payload)
	append(&frame, u8(n >> 16), u8(n >> 8), u8(n), 0x00, 0x01 if end else 0x00)
	append(&frame, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
	append(&frame, ..payload)
	return string(frame[:])
}

// Once nothing can change until the client reads, the server does not spin:
// it resumes fewer than 20 times and passes fewer than 40 in a second (its
// ticks wake it once a second). Measured in a steady second: one in which no
// octet reached the client (its receive queue did not move), after a second
// that was quiet and steady too. Not after a fixed sleep: the work before the
// stall (the sockets filling, which took 36 to 47 resumes over the first
// second, an upload taken in) spilled into a fixed second on a loaded host.
// Not in any second after a quiet one either: the client's kernel may open
// its receive window by itself (macOS grows a socket's receive buffer), and
// the server then writes into it, 210 resumes and 3.4 MB in a second, which
// is progress, not a spin. A server that spins never has a steady second
// that is quiet; 30 s is the hang guard. The "second" is as long as it was
// measured (span, h2b_seconds): a host that stalls the sleep
// allows the server its ticks for that time, so the bounds scale with it. The
// resumes and passes of the second measured, its span, how many seconds it
// took, and whether the connection still served.
h2b_quiet_second :: proc(
	server: ^async.H2_Server,
	client: net.TCP_Socket,
) -> (
	resumes, passes, span: u64,
	seconds: int,
	serving: bool,
) {
	began := time.tick_now()
	quiet := false
	for {
		window := time.tick_now()
		before := async.h2_server_stats(server)
		queued := e2e_tcp_queued(client)
		time.sleep(time.Second)
		after := async.h2_server_stats(server)
		moved := e2e_tcp_queued(client) != queued
		span = h2b_seconds(window)
		seconds += 1
		// A connection that retired has its counters zeroed by
		// h2_server_destroy (a difference across it would wrap); a live one
		// has resumed at least once.
		serving = after.resumes > 0 && after.resumes >= before.resumes && after.passes >= before.passes
		if !serving {
			return 0, 0, span, seconds, false
		}
		resumes, passes = after.resumes - before.resumes, after.passes - before.passes
		if quiet && !moved || time.tick_since(began) >= 30 * time.Second {
			return resumes, passes, span, seconds, serving
		}
		quiet = !moved && h2b_quiet(resumes, passes, span)
	}
}

// Fewer than 20 resumes and 40 passes a second, over span seconds.
h2b_quiet :: proc(resumes, passes, span: u64) -> bool {
	return resumes < 20 * span && passes < 40 * span
}

// The whole seconds since began, measured, rounded to the nearest and at
// least one.
h2b_seconds :: proc(began: time.Tick) -> u64 {
	return max(1, u64(time.duration_seconds(time.tick_since(began)) + 0.5))
}

// Reads until the server wrote again: the write stall it was in ends, and the
// next refused write begins one of its own. Reading a frame is not enough:
// the server's socket is reported writable only once a good part of its send
// buffer drained (a third of it on Linux), and until then the server writes
// nothing and the stall runs on. Three phases on one stall took 9 s under the
// address sanitizer, past the 8 s bound, which ended the connection in the
// third.
h2b_read_more :: proc(p: ^H2I_Raw, server: ^async.H2_Server, began: time.Tick) {
	if server == nil {
		return
	}
	sent := async.h2_server_stats(server).bytes_sent
	for async.h2_server_stats(server).bytes_sent == sent && !p.eof && time.tick_since(began) < 60 * time.Second {
		h2i_pump(p)
	}
}

@(test)
h2_server_blocked_output_waits :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	// The output rule is off for /four-free, so the server holds the
	// connection however slowly the client reads; and the write stall's
	// bound (response_timeout, 5 s by default) is 8 s, under the 10 s
	// h2e_app_stop waits for the close it also bounds: each phase waits for
	// a quiet second, and on a loaded host a stall bound passed while the
	// test waited ended the connection (streams_open 0). Before each phase
	// after the first the client reads until the server wrote again
	// (h2b_read_more), so each starts a stall of its own.
	app.send_buffer = async.SERVER_SEND_BUFFER
	h2e_app_start(&app, &r, {idle_timeout = time.Minute, response_rate_grace = time.Minute, response_timeout = 8 * time.Second})

	// The system's receive buffer: shrunk after the connection advertised
	// its window, the kernel let a little more through every half second or
	// so (TCP's probes of a closed window), and each let the server write
	// and resume. The server's send buffer is the unified server's: Linux
	// grows a socket's own up to 4 MiB (tcp_wmem), which took the whole
	// response, and the handler was done before the client stopped reading.
	// 4 MiB is then far past what both sockets hold. The client's window is
	// held to 64 KiB from its SYN (h2b_dial): a window the kernel tuned grew
	// with what h2b_read_more read, by megabytes on Linux and macOS, and the
	// server wrote the rest of the response into it, so the later phases
	// measured a connection with nothing left to write.
	p := h2b_dial(app.port, 64 * 1024)
	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_WIDE + H2O_WINDOW_WIDE))
	// The server's SETTINGS, answered, so no SETTINGS deadline runs.
	began := time.tick_now()
	for p.frames[4] == 0 && time.tick_since(began) < 5 * time.Second {
		h2i_pump(p)
	}
	assert(h2i_send(p, h2i_get(1, "/four-free")))
	// Some of the response, then the client reads nothing more.
	for p.data == 0 && time.tick_since(began) < 5 * time.Second {
		h2i_pump(p)
	}
	testing.expect(t, p.data > 0, "the response began")

	server := h2e_first_server(&app, 2 * time.Second)
	testing.expect(t, server != nil, "the connection serves")
	if server != nil {
		resumes, passes, span, seconds, serving := h2b_quiet_second(server, p.socket)
		after := async.h2_server_stats(server)
		log.infof("a server whose peer stopped reading: %d resumes, %d passes in the quiet second (%d s measured), %d seconds in (%d octets read)", resumes, passes, span, seconds, p.data)
		testing.expect(t, serving, "the connection serves while its output is blocked")
		testing.expect_value(t, after.streams_open, 1)
		testing.expectf(t, h2b_quiet(resumes, passes, span), "%d resumes, %d passes in %d s while the output was blocked", resumes, passes, span)
	}
	// The server writes again and its stall starts over.
	h2b_read_more(p, server, began)
	// An upload on a second stream while the output stays blocked: the
	// handler reads it, so the server owes WINDOW_UPDATEs it cannot queue.
	// Nothing can change until the client reads either.
	assert(h2i_send(p, h2b_post(3, "/nolimit")))
	piece := make([]u8, 15000, context.temp_allocator)
	for _ in 0 ..< 4 {
		assert(h2i_send(p, h2b_data(3, piece)))
	}
	if server != nil {
		resumes, passes, span, seconds, serving := h2b_quiet_second(server, p.socket)
		log.infof("the same with credit owed for an upload: %d resumes, %d passes in the quiet second (%d s measured), %d seconds in", resumes, passes, span, seconds)
		testing.expect(t, serving, "the connection serves with credit owed")
		testing.expectf(t, h2b_quiet(resumes, passes, span), "%d resumes, %d passes in %d s with credit owed", resumes, passes, span)
	}
	assert(h2i_send(p, h2b_data(3, nil, true)))
	h2b_read_more(p, server, began)
	// Shut down while still blocked: the GOAWAY waits behind the output too,
	// and nothing changes until the client reads. The engine reported a
	// little work on every feed with nothing to read, which the connection
	// took for progress: it passed and resumed thousands of times a second.
	if server != nil {
		async.h2_server_shutdown(server, async.deadline_after(app.r, 30 * time.Second))
		resumes, passes, span, seconds, serving := h2b_quiet_second(server, p.socket)
		log.infof("the same, shut down: %d resumes, %d passes in the quiet second (%d s measured), %d seconds in", resumes, passes, span, seconds)
		testing.expect(t, serving, "the connection serves once shut down")
		testing.expectf(t, h2b_quiet(resumes, passes, span), "%d resumes, %d passes in %d s shut down", resumes, passes, span)
	}
	start := async.h2_server_stats(server) if server != nil else {}

	// The client reads the rest: the blocked connection still delivers.
	began = time.tick_now()
	for !p.eof && !(h2i_ended(p, 1) && h2i_ended(p, 3)) && time.tick_since(began) < 30 * time.Second {
		h2i_pump(p)
	}
	testing.expect_value(t, p.data, H2O_FOUR + 60000)
	if server != nil {
		end := async.h2_server_stats(server)
		log.infof("reading the rest: %d resumes, %d passes", end.resumes - start.resumes, end.passes - start.passes)
	}

	h2i_close(p)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// The same over TLS, with curl reading 256 KiB a second (--limit-rate): the
// server's output waits behind the socket most of the time, so its resumes
// follow the client's reads, not a spin. Measured once the response is
// flowing (the server sent 512 KiB; 30 s is the hang guard) and bounded by
// the progress of the interval measured: a few resumes for each TLS record's
// worth of octets sent, plus the ticks. A spinning server resumes thousands
// of times with no progress.
@(test)
h2_server_blocked_tls_output_waits :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl)
	if !has_curl {
		return
	}
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	alpn := []string{async.ALPN_H2}
	tls := async.Accept_TLS_Config {
		certificates = {store},
		next_protos  = alpn,
	}
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	app.tls = &tls
	h2e_app_start(&app, &r, {idle_timeout = time.Minute, response_rate_grace = time.Minute})

	job := new(H2E_Curl_Job)
	defer free(job)
	job.command = []string {
		curl, "-sS", "-k", "--http2", "--max-time", "60", "--limit-rate", "256K", "-o", "/dev/null",
		fmt.aprintf("https://127.0.0.1:%d/four-free", app.port, allocator = allocator),
	}
	defer delete(job.command[len(job.command) - 1], allocator)
	worker := thread.create_and_start_with_poly_data(job, proc(job: ^H2E_Curl_Job) {
		job.exit, _, _ = h2e_execute(job.command)
	})
	server := h2e_first_server(&app, 10 * time.Second)
	testing.expect(t, server != nil, "the connection serves")
	if server != nil {
		began := time.tick_now()
		for async.h2_server_stats(server).bytes_sent < 512 << 10 && time.tick_since(began) < 30 * time.Second {
			time.sleep(10 * time.Millisecond)
		}
		before := async.h2_server_stats(server)
		testing.expectf(t, before.bytes_sent >= 512 << 10, "the response is flowing: %d octets sent", before.bytes_sent)
		window := time.tick_now()
		time.sleep(2 * time.Second)
		after := async.h2_server_stats(server)
		seconds := h2b_seconds(window)
		resumes, passes := after.resumes - before.resumes, after.passes - before.passes
		records := (after.bytes_sent - before.bytes_sent) / 16384
		allowed := 50 + 8 * records + 4 * seconds
		log.infof("a TLS server whose peer reads 256 KiB a second: %d resumes, %d passes, %d records sent in %d s (%d resumes allowed)", resumes, passes, records, seconds, allowed)
		testing.expectf(t, resumes <= allowed && passes <= 2 * allowed, "%d resumes, %d passes for %d records in %d s", resumes, passes, records, seconds)
	}
	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, job.exit, 0)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil, "store destroyed")
}

// Sends frame whole for the flood, through send timeouts, until the
// connection retired (retired set) or the socket failed: false then. last is
// when an octet last went out.
h2b_flood_send :: proc(p: ^H2I_Raw, frame: string, app: ^H2E_App, last: ^time.Tick, retired: ^bool) -> bool {
	rest := transmute([]u8)frame
	for len(rest) > 0 {
		n, error := net.send_tcp(p.socket, rest)
		if n > 0 {
			rest = rest[n:]
			last^ = time.tick_now()
		}
		#partial switch error {
		case .None:
		case .Timeout, .Would_Block, .Interrupted:
			if sync.sema_wait_with_timeout(&app.retired, time.Millisecond) {
				retired^ = true
				return false
			}
		case:
			return false
		}
	}
	return true
}

// h2i_dial with the window the client advertises held to window octets
// before it connects: a window advertised in the SYN is never taken back.
h2b_dial :: proc(port: int, window: int) -> ^H2I_Raw {
	fd := posix.socket(.INET, .STREAM)
	assert(fd >= 0)
	socket := net.TCP_Socket(fd)
	_ = async.set_close_on_exec(socket)
	e2e_tcp_small_window(socket, window)
	address := posix.sockaddr_in {
		sin_family = .INET,
		sin_port   = u16be(port),
		sin_addr   = {s_addr = u32be(0x7f000001)},
	}
	when ODIN_OS == .Darwin {
		address.sin_len = size_of(address)
	}
	assert(posix.connect(fd, (^posix.sockaddr)(&address), size_of(address)) == .OK)
	p := new(H2I_Raw, runtime.heap_allocator())
	p.socket = socket
	_ = net.set_option(socket, .Receive_Timeout, 20 * time.Millisecond)
	return p
}

// An outbound flood against a peer that never reads (RFC 9113 section 10.5:
// credit withheld at the TCP layer): the peer sends PINGs, or GET requests
// for a short body, as fast as the server takes them and reads nothing.
// PINGs run with the unproductive budget off, so only the output bounds
// hold: the server's control slots fill and it stops reading, its socket
// fills and its write stalls, and once the write has made no progress for
// close_timeout (response_timeout) the connection ends. Requests run with
// the default limits, the refusals past the stream limit spending the
// budget, and again with the budget off: nothing then fails the connection
// for the flood itself. The peer answers no PING, so the engine cannot
// retire the refused streams, and its responses wait for credit the peer
// never grants (its connection window is spent), bounded by
// response_idle_timeout; once they are reset the idle connection closes
// with a GOAWAY, or by the write stall if the socket filled first. Every
// way the connection ends and its memory stays bounded.
@(test)
h2_server_ends_an_outbound_flood_its_peer_never_reads :: proc(t: ^testing.T) {
	// Three rows, each a flood of up to 60 s and a wait of up to 60 s: hang
	// guards, not measures of how soon the connection ends, which on an idle
	// host is within a second or two of the stall and on a loaded one is
	// when the task gets through its backlog.
	testing.set_fail_timeout(t, 420 * time.Second)
	defer free_all(context.temp_allocator)
	rows := [?]struct {
		requests, budget: bool,
	}{{false, false}, {true, true}, {true, false}}
	for row in rows {
		requests, budget := row.requests, row.budget
		m := new(H2M_Tracker, runtime.heap_allocator())
		mem.tracking_allocator_init(&m.track, runtime.heap_allocator())
		r: async.Runtime
		h2e_runtime(&r)
		app: H2E_App
		limits := async.H2_SERVER_DEFAULT_LIMITS
		if !budget {
			// The output bounds alone must end the connection, not the
			// unproductive budget.
			limits.unproductive_frames = 0
		}
		config := async.H2_Server_Config {
			allocator           = h2m_allocator(m),
			limits              = limits,
			idle_timeout        = time.Minute,
			response_timeout    = time.Second,
			response_rate_grace = time.Minute,
		}
		if requests && !budget {
			// The responses wait for credit, then the connection is idle.
			config.response_idle_timeout = time.Second
			config.idle_timeout = time.Second
		}
		// The client never reads, and its window is small from its SYN on, so
		// the server's output soon waits on it (e2e_tcp_small_window: on
		// Linux 7.0 a small receive buffer instead stopped the client's own
		// flood, and the server, with nothing to write, waited for input
		// until the 10 s frame deadline or the idle timeout). The requests'
		// window holds the responses that spend the client's connection
		// window, so the refusals then spend the budget before the output
		// waits.
		app.send_buffer = async.SERVER_SEND_BUFFER
		h2e_app_start(&app, &r, config)
		p := h2b_dial(app.port, 64 * 1024 if requests else 4096)
		// A send that times out asks whether the connection ended.
		_ = net.set_option(p.socket, .Send_Timeout, 100 * time.Millisecond)
		assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS))
		began := time.tick_now()
		for p.frames[4] == 0 && time.tick_since(began) < 5 * time.Second {
			h2i_pump(p)
		}

		// Flood until the connection ends. A send that times out is not yet
		// the end of the server's reading: a server task that is not
		// scheduled for a second takes no input either, and a flood cut
		// short there leaves output the socket holds whole, which ends
		// nothing. Nor is a count of frames: the PING acknowledgements of
		// 200000 frames can fit in the sockets' buffers, the server then
		// never blocks, and the connection ends idle, which says nothing of
		// a flood. The flood stalled when an octet last went out.
		sent := 0
		peak := 0
		stalled := time.tick_now()
		retired := false
		for !retired && time.tick_since(began) < 60 * time.Second {
			frame := h2i_get(u32(2 * sent + 1), "/hello") if requests else H2I_PING
			if !h2b_flood_send(p, frame, &app, &stalled, &retired) {
				break
			}
			sent += 1
			if sent % 256 == 0 {
				peak = max(peak, h2m_current(m))
				free_all(context.temp_allocator)
			}
		}
		for !retired && time.tick_since(stalled) < 60 * time.Second {
			peak = max(peak, h2m_current(m))
			retired = sync.sema_wait_with_timeout(&app.retired, 50 * time.Millisecond)
		}
		ended := time.tick_since(stalled)
		log.infof(
			"an outbound flood (requests %v, budget %v): %d frames sent, peak %d bytes, ended %v after the flood stalled: %v",
			requests,
			budget,
			sent,
			peak,
			ended,
			app.failures[0],
		)
		testing.expectf(t, retired, "requests %v, budget %v: the connection never ended", requests, budget)
		// What ended it: the write stall for PINGs, the budget for requests
		// it limits (the engine's Enhance_Your_Calm); with the budget off,
		// the idle close (its GOAWAY written, no failure), or the write stall
		// if the socket's buffers filled first, never the budget.
		failure := app.failures[0]
		switch {
		case !requests:
			testing.expectf(t, failure == .Deadline_Exceeded, "requests %v, budget %v: the connection ended with %v", requests, budget, failure)
		case budget:
			testing.expectf(t, failure == async.H2_Error_Code.Enhance_Your_Calm, "requests %v, budget %v: the connection ended with %v", requests, budget, failure)
		case:
			testing.expectf(t, failure == nil || failure == .Deadline_Exceeded, "requests %v, budget %v: the connection ended with %v", requests, budget, failure)
		}
		testing.expectf(t, peak < 4 * 1024 * 1024, "requests %v, budget %v: %d bytes at the peak", requests, budget, peak)
		if retired {
			sync.post(&app.retired)
		}

		h2i_close(p)
		h2e_app_stop(t, &app)
		end_runtime(t, &r)
		testing.expect_value(t, h2m_current(m), 0)
		mem.tracking_allocator_destroy(&m.track)
		free(m, runtime.heap_allocator())
	}
}

// The peer resets its TCP connection (SO_LINGER 0) in the middle of a large
// response: the server's write fails, the handler runs once more closed and
// reset, and the connection retires at once, without spinning on the dead
// socket.
@(test)
h2_server_write_failure_mid_response_ends_the_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {idle_timeout = time.Minute, response_timeout = time.Minute, response_rate_grace = time.Minute})
	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS))
	assert(h2i_send(p, h2i_get(1, "/endless")))
	began := time.tick_now()
	for p.data < 32768 && !p.eof && time.tick_since(began) < 5 * time.Second {
		h2i_pump(p)
	}
	testing.expect(t, p.data >= 32768, "the response began")
	_ = net.set_option(p.socket, .Linger, time.Duration(0))
	reset := time.tick_now()
	h2i_close(p)
	retired := sync.sema_wait_with_timeout(&app.retired, 10 * time.Second)
	ended := time.tick_since(reset)
	testing.expect(t, retired, "the connection retired")
	testing.expectf(t, ended < 3 * time.Second, "the connection retired %v after the reset", ended)
	if retired {
		sync.post(&app.retired)
	}
	testing.expect_value(t, int(sync.atomic_load(&app.resets)), 1)
	testing.expectf(t, app.reset_read != nil && app.reset_read != .Pending, "a read after the reset said %v", app.reset_read)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expectf(t, app.failures[0] != nil, "the connection ended without a failure")
	testing.expectf(t, app.cancels[0] == 0, "%d cancels", app.cancels[0])
}

// The request flood with every timeout a minute, so nothing ends the
// connection, and enough requests to spend the peer's connection window on
// the short bodies: the send pool then holds its chunks for responses the
// peer grants no credit, and the next response's DATA has no room. The task
// waits for the room to come back with whatever progress brings it, instead
// of asking the engine every pass and yielding on the refusal, which resumed
// it about ten thousand times a second for as long as the peer stayed.
@(test)
h2_server_waits_while_its_send_pool_is_full :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	limits := async.H2_SERVER_DEFAULT_LIMITS
	limits.unproductive_frames = 0
	h2e_app_start(
		&app,
		&r,
		{
			limits = limits,
			idle_timeout = time.Minute,
			response_timeout = time.Minute,
			response_idle_timeout = time.Minute,
			response_rate_grace = time.Minute,
		},
	)
	p := h2i_dial(app.port)
	_ = net.set_option(p.socket, .Receive_Buffer_Size, 4096)
	_ = net.set_option(p.socket, .Send_Timeout, 100 * time.Millisecond)
	assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS))
	began := time.tick_now()
	for p.frames[4] == 0 && time.tick_since(began) < 5 * time.Second {
		h2i_pump(p)
	}
	server := h2e_first_server(&app, 10 * time.Second)
	// Every request, through send timeouts: a server task that is not
	// scheduled for a while takes no input, and a flood cut short there may
	// not spend the window. Then a PING: its ACK says the server read and
	// handled everything before it, so the requests past the stream limit
	// were refused and the pool holds what it can. The server takes the
	// backlog about one request a resume: a second or two on an idle host,
	// and half a minute on one running a few hundred threads, so the wait
	// for the ACK is bounded only by the test's own timeout.
	sent := 0
	last := began
	retired := false
	for sent < 20000 && time.tick_since(began) < 60 * time.Second {
		if !h2b_flood_send(p, h2i_get(u32(2 * sent + 1), "/hello"), &app, &last, &retired) {
			break
		}
		sent += 1
		if sent % 256 == 0 {
			free_all(context.temp_allocator)
		}
	}
	testing.expect_value(t, sent, 20000)
	acked := sent == 20000 && h2b_flood_send(p, H2I_PING, &app, &last, &retired)
	// Reading takes the output out of the socket, which the server does not
	// wait on (flow control holds it back), and grants no credit.
	for acked && p.frames[6] == 0 && !p.eof && time.tick_since(began) < 150 * time.Second {
		h2i_pump(p)
	}
	acked = acked && p.frames[6] > 0
	if testing.expect(t, server != nil, "the connection serves") {
		// The seconds that passed, measured: a host that stalled the sleep
		// allows the server its ticks for them. A spinning server resumes
		// thousands of times a second.
		window := time.tick_now()
		before := async.h2_server_stats(server)
		time.sleep(2 * time.Second)
		after := async.h2_server_stats(server)
		seconds := h2b_seconds(window)
		resumes := after.resumes - before.resumes
		log.infof("a full send pool and nothing moving: %d requests sent, input read %v, %d streams open, %d resumes in %d s", sent, acked, after.streams_open, resumes, seconds)
		testing.expect(t, acked, "the server read the input")
		testing.expectf(t, resumes < 200 * seconds, "%d resumes in %d s", resumes, seconds)
	}
	h2i_close(p)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}
