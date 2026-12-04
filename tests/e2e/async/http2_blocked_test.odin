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
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import http2 "shared:async/http/v2"
import art "shared:async/runtime"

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
// that is quiet; 30 s is the hang guard. The resumes and passes of the second
// measured, and how many seconds it took.
h2b_quiet_second :: proc(server: ^async.H2_Server, client: net.TCP_Socket) -> (resumes, passes: u64, seconds: int) {
	began := time.tick_now()
	quiet := false
	for {
		before := async.h2_server_stats(server)
		queued := e2e_tcp_queued(client)
		time.sleep(time.Second)
		after := async.h2_server_stats(server)
		moved := e2e_tcp_queued(client) != queued
		resumes, passes = after.resumes - before.resumes, after.passes - before.passes
		seconds += 1
		if quiet && !moved || time.tick_since(began) >= 30 * time.Second {
			return
		}
		quiet = !moved && resumes < 20 && passes < 40
	}
}

// Reads until the client has taken more of the response: the server can
// write again, and the write stall it was in ends.
h2b_read_more :: proc(p: ^H2I_Raw, began: time.Tick) {
	seen := p.data
	for p.data == seen && !p.eof && time.tick_since(began) < 60 * time.Second {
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
	// test waited ended the connection (streams_open 0). The client reads a
	// frame before each phase after the first, so each starts a stall of its
	// own: two phases on one stall took 7 s under the address sanitizer, and
	// the bound cut the connection in the middle of the second.
	app.send_buffer = async.SERVER_SEND_BUFFER
	h2e_app_start(&app, &r, {idle_timeout = time.Minute, response_rate_grace = time.Minute, response_timeout = 8 * time.Second})

	// The system's receive buffer: shrunk after the connection advertised
	// its window, the kernel let a little more through every half second or
	// so (TCP's probes of a closed window), and each let the server write
	// and resume. The server's send buffer is the unified server's: Linux
	// grows a socket's own up to 4 MiB (tcp_wmem), which took the whole
	// response, and the handler was done before the client stopped reading.
	// 4 MiB is then far past what both sockets hold.
	p := h2i_dial(app.port)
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
		resumes, passes, seconds := h2b_quiet_second(server, p.socket)
		after := async.h2_server_stats(server)
		log.infof("a server whose peer stopped reading: %d resumes, %d passes in the quiet second, %d seconds in (%d octets read)", resumes, passes, seconds, p.data)
		testing.expect_value(t, after.streams_open, 1)
		testing.expectf(t, resumes < 20 && passes < 40, "%d resumes, %d passes in 1 s while the output was blocked", resumes, passes)
	}
	// One more frame read: the server writes again and its stall starts over.
	h2b_read_more(p, began)
	// An upload on a second stream while the output stays blocked: the
	// handler reads it, so the server owes WINDOW_UPDATEs it cannot queue.
	// Nothing can change until the client reads either.
	assert(h2i_send(p, h2b_post(3, "/nolimit")))
	piece := make([]u8, 15000, context.temp_allocator)
	for _ in 0 ..< 4 {
		assert(h2i_send(p, h2b_data(3, piece)))
	}
	if server != nil {
		resumes, passes, seconds := h2b_quiet_second(server, p.socket)
		log.infof("the same with credit owed for an upload: %d resumes, %d passes in the quiet second, %d seconds in", resumes, passes, seconds)
		testing.expectf(t, resumes < 20 && passes < 40, "%d resumes, %d passes in 1 s with credit owed", resumes, passes)
	}
	assert(h2i_send(p, h2b_data(3, nil, true)))
	h2b_read_more(p, began)
	// Shut down while still blocked: the GOAWAY waits behind the output too,
	// and nothing changes until the client reads. The engine reported a
	// little work on every feed with nothing to read, which the connection
	// took for progress: it passed and resumed thousands of times a second.
	if server != nil {
		async.h2_server_shutdown(server, async.deadline_after(app.r, 30 * time.Second))
		resumes, passes, seconds := h2b_quiet_second(server, p.socket)
		log.infof("the same, shut down: %d resumes, %d passes in the quiet second, %d seconds in", resumes, passes, seconds)
		testing.expectf(t, resumes < 20 && passes < 40, "%d resumes, %d passes in 1 s shut down", resumes, passes)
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
// follow the client's reads, not a spin.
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
	time.sleep(time.Second)
	if server != nil {
		before := async.h2_server_stats(server)
		time.sleep(2 * time.Second)
		after := async.h2_server_stats(server)
		resumes, passes := after.resumes - before.resumes, after.passes - before.passes
		log.infof("a TLS server whose peer reads 256 KiB a second: %d resumes, %d passes in 2 s", resumes, passes)
		testing.expectf(t, resumes < 400 && passes < 800, "%d resumes, %d passes in 2 s", resumes, passes)
	}
	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, job.exit, 0)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil, "store destroyed")
}

dbg_server: ^async.H2_Server
dbg_tick, dbg_began: time.Tick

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
			if dbg_server != nil && time.tick_since(dbg_tick) >= 250 * time.Millisecond {
				dbg_tick = time.tick_now()
				h2b_debug("blocked", dbg_server, p, -1, dbg_began)
			}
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

h2b_debug :: proc(tag: string, server: ^async.H2_Server, p: ^H2I_Raw, sent: int, began: time.Tick) {
	if server == nil {
		log.infof("DBG %s t=%v sent=%d no server", tag, time.tick_since(began), sent)
		return
	}
	d := &server._driver
	st := async.h2_server_stats(server)
	es, _ := http2.connection_stats(&d.engine)
	rp, _ := http2.connection_receive_progress(&d.engine)
	{
		sock := d.stream._socket
		rr := sock._runtime
		sync.lock(&rr.reactor.mu)
		slot, _, lerr := art.lookup_socket_locked(sock)
		if lerr == nil {
			log.infof("DBG slot waiting=%v ready=%v expired=%v dl=%d srvq=%d task_state=%v", slot.waiting, slot.ready, slot.expired, slot.deadline_ns, e2e_tcp_queued(slot.socket), slot.task.state)
		} else {
			log.infof("DBG slot lookup %v", lerr)
		}
		sync.unlock(&rr.reactor.mu)
	}
	log.infof(
		"DBG %s t=%v sent=%d cq=%d res=%d pass=%d wd=%v chg=%v frame_dl=%v ing=%d out_n=%d out_b=%d out_cap=%d ctl_b=%d borrowed=%v recv=%v frames=%d unprod=%d gone=%v closing=%v fed=%v",
		tag, time.tick_since(began), sent, e2e_tcp_queued(p.socket), st.resumes, st.passes,
		d.write_deadline.at != 0, d.stall.charged, d.frame_deadline.at != 0, d.ingress_len,
		es.output_count, es.output_bytes, es.output_capacity, es.control_frame_bytes, es.output_borrowed,
		rp.receiving, rp.frames, es.unproductive_left, d.peer_gone, d.closing, d.fed,
	)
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
		// The server's send buffer is the unified server's. Linux grows a
		// socket's own from 16 KiB up to 4 MiB (tcp_wmem), and each time it
		// grew it took another write the client never read, which ended the
		// write stall: the PINGs ended the connection 10 s after the flood
		// stalled or not at all, and the requests filled the first 16 KiB
		// before the refusals spent the budget, so the stall ended them
		// instead.
		app.send_buffer = async.SERVER_SEND_BUFFER
		h2e_app_start(&app, &r, config)
		p := h2i_dial(app.port)
		_ = net.set_option(p.socket, .Receive_Buffer_Size, 4096)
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
		dbg_server = h2e_first_server(&app, 2 * time.Second)
		dbg_began = began
		dbg_last := time.tick_now()
		for !retired && time.tick_since(began) < 60 * time.Second {
			if time.tick_since(dbg_last) >= 500 * time.Millisecond {
				dbg_last = time.tick_now()
				h2b_debug("flood", dbg_server, p, sent, began)
			}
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
		log.infof("DBG stalled at t=%v sent=%d", time.tick_diff(began, stalled), sent)
		for !retired && time.tick_since(stalled) < 60 * time.Second {
			if time.tick_since(dbg_last) >= 500 * time.Millisecond {
				dbg_last = time.tick_now()
				h2b_debug("wait", dbg_server, p, sent, began)
			}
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
		// it limits; with the budget off, the idle close (its GOAWAY
		// written, no failure), or the write stall if the socket's buffers
		// filled first, never the budget.
		failure := app.failures[0]
		switch {
		case !requests:
			testing.expectf(t, failure == .Deadline_Exceeded, "requests %v, budget %v: the connection ended with %v", requests, budget, failure)
		case budget:
			testing.expectf(t, failure == .Protocol_Failed, "requests %v, budget %v: the connection ended with %v", requests, budget, failure)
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
		before := async.h2_server_stats(server)
		time.sleep(2 * time.Second)
		after := async.h2_server_stats(server)
		resumes := after.resumes - before.resumes
		log.infof("a full send pool and nothing moving: %d requests sent, input read %v, %d streams open, %d resumes in 2 s", sent, acked, after.streams_open, resumes)
		testing.expect(t, acked, "the server read the input")
		testing.expectf(t, resumes < 400, "%d resumes in 2 s", resumes)
	}
	h2i_close(p)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}
