package async_e2e

// A connection whose only pending work is output the peer does not read
// (plan 084, Saba's note on the facade's progress rule): the server queued
// frames, the socket is full, and nothing else can change until the peer
// reads. The connection waits for the socket to drain; it does not take pass
// after pass, resume after resume.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:net"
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

@(test)
h2_server_blocked_output_waits :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	// The output rule is off for /four-free, so the server holds the
	// connection however slowly the client reads.
	h2e_app_start(&app, &r, {idle_timeout = time.Minute, response_rate_grace = time.Minute})

	p := h2i_dial(app.port)
	_ = net.set_option(p.socket, .Receive_Buffer_Size, 32 * 1024)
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
	// The socket fills.
	time.sleep(500 * time.Millisecond)
	if server != nil {
		before := async.h2_server_stats(server)
		time.sleep(time.Second)
		after := async.h2_server_stats(server)
		resumes, passes := after.resumes - before.resumes, after.passes - before.passes
		log.infof("a server whose peer stopped reading: %d resumes, %d passes in 1 s (%d octets read)", resumes, passes, p.data)
		testing.expect_value(t, after.streams_open, 1)
		testing.expectf(t, resumes < 20 && passes < 40, "%d resumes, %d passes in 1 s while the output was blocked", resumes, passes)
	}
	// An upload on a second stream while the output stays blocked: the
	// handler reads it, so the server owes WINDOW_UPDATEs it cannot queue.
	// Nothing can change until the client reads either.
	assert(h2i_send(p, h2b_post(3, "/nolimit")))
	piece := make([]u8, 15000, context.temp_allocator)
	for _ in 0 ..< 4 {
		assert(h2i_send(p, h2b_data(3, piece)))
	}
	time.sleep(500 * time.Millisecond)
	if server != nil {
		before := async.h2_server_stats(server)
		time.sleep(time.Second)
		after := async.h2_server_stats(server)
		resumes, passes := after.resumes - before.resumes, after.passes - before.passes
		log.infof("the same with credit owed for an upload: %d resumes, %d passes in 1 s", resumes, passes)
		testing.expectf(t, resumes < 20 && passes < 40, "%d resumes, %d passes in 1 s with credit owed", resumes, passes)
	}
	assert(h2i_send(p, h2b_data(3, nil, true)))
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
	store, store_error := async.credential_store_from_pem(CHAIN, KEY, allocator)
	assert(store_error.kind == .None)
	alpn := []string{async.ALPN_H2}
	tls := async.Accept_TLS_Config {
		store = store,
		alpn  = alpn,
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
	testing.expect(t, async.credential_store_destroy(store).kind == .None, "store destroyed")
}
