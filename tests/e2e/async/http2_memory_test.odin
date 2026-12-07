package async_e2e

// What an HTTP/2 server connection holds through the configured allocator
// (plan 084, Saba's note on idle memory): idle after the preface, after 100
// requests came and went one by one, while 100 are open at once, and once
// they ended; and a TLS connection with one request open, through the
// Stream's allocator too. At v0.9.0 these were 278656 bytes idle, 1140736
// after the 100 open requests ended, and 372036 for the TLS connection: every
// stream record kept a send ring as long as the whole send pool, every header
// section of the pool its storage from the start, and the TLS server its three
// record buffers.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

// A tracking allocator behind a lock: the connection task runs on any worker.
H2M_Tracker :: struct {
	mu:    sync.Mutex,
	track: mem.Tracking_Allocator,
}

h2m_allocator :: proc(m: ^H2M_Tracker) -> mem.Allocator {
	return {
		procedure = proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
			m := cast(^H2M_Tracker)data
			sync.lock(&m.mu)
			defer sync.unlock(&m.mu)
			inner := mem.tracking_allocator(&m.track)
			return inner.procedure(inner.data, mode, size, alignment, old, old_size, loc)
		},
		data = m,
	}
}

h2m_current :: proc(m: ^H2M_Tracker) -> int {
	sync.lock(&m.mu)
	defer sync.unlock(&m.mu)
	return int(m.track.current_memory_allocated)
}

// RST_STREAM (CANCEL) on stream id.
h2m_reset :: proc(id: u32) -> string {
	frame := make([dynamic]u8, context.temp_allocator)
	append(&frame, 0, 0, 4, 0x03, 0)
	append(&frame, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
	append(&frame, 0, 0, 0, 8)
	return string(frame[:])
}

// Pumps until the tracked bytes have not moved for 200 ms (at most 5 s): the
// server has settled, or the host has not run its task for 200 ms. Where that
// would fail the test, h2m_settle_to waits for the bytes to come down first.
h2m_settle :: proc(p: ^H2I_Raw, m: ^H2M_Tracker) -> int {
	last, since := -1, time.tick_now()
	began := time.tick_now()
	for time.tick_since(began) < 5 * time.Second {
		h2i_pump(p)
		now := h2m_current(m)
		if now != last {
			last, since = now, time.tick_now()
		} else if time.tick_since(since) > 200 * time.Millisecond {
			break
		}
	}
	return last
}

// Pumps until the tracked bytes are at most limit, then settles
// (h2m_settle): what the server is to release is released however late the
// host runs its task, and a server that keeps more than limit fails the test
// once the 30 s hang guard passes.
h2m_settle_to :: proc(p: ^H2I_Raw, m: ^H2M_Tracker, limit: int) -> int {
	began := time.tick_now()
	for h2m_current(m) > limit && time.tick_since(began) < 30 * time.Second {
		h2i_pump(p)
	}
	return h2m_settle(p, m)
}

// h2m_settle for a client that is not pumped (curl): sleeps where it pumps.
h2m_settle_unpumped :: proc(m: ^H2M_Tracker) -> int {
	last, since := -1, time.tick_now()
	began := time.tick_now()
	for time.tick_since(began) < 5 * time.Second {
		time.sleep(time.Millisecond)
		now := h2m_current(m)
		if now != last {
			last, since = now, time.tick_now()
		} else if time.tick_since(since) > 200 * time.Millisecond {
			break
		}
	}
	return last
}

// h2m_settle_to for a client that is not pumped: waits until the tracked
// bytes are at most limit (30 s is the hang guard), then settles.
h2m_settle_to_unpumped :: proc(m: ^H2M_Tracker, limit: int) -> int {
	began := time.tick_now()
	for h2m_current(m) > limit && time.tick_since(began) < 30 * time.Second {
		time.sleep(time.Millisecond)
	}
	return h2m_settle_unpumped(m)
}

@(test)
h2_server_connection_memory :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	m := new(H2M_Tracker, runtime.heap_allocator())
	defer free(m, runtime.heap_allocator())
	mem.tracking_allocator_init(&m.track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&m.track)

	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {allocator = h2m_allocator(m), idle_timeout = time.Minute, response_timeout = time.Minute})
	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS))
	// The server's SETTINGS and its ACK of ours: the connection is set up.
	began := time.tick_now()
	for p.frames[4] < 2 && time.tick_since(began) < H2I_HANG_GUARD {
		h2i_pump(p)
	}
	testing.expectf(t, p.frames[4] >= 2, "the server's SETTINGS and ACK came: %d SETTINGS frames", p.frames[4])
	idle := h2m_settle(p, m)

	for i in 0 ..< 100 {
		id := u32(2 * i + 1)
		assert(h2i_send(p, h2i_get(id, "/hello")))
		began = time.tick_now()
		for !h2i_ended(p, id) && time.tick_since(began) < H2I_HANG_GUARD {
			h2i_pump(p)
		}
		testing.expectf(t, h2i_ended(p, id), "request %d ended", i)
		p.ends = 0
	}
	sequential := h2m_settle_to(p, m, idle + 32 * 1024 - 1)

	for i in 0 ..< 100 {
		assert(h2i_send(p, h2i_get(u32(201 + 2 * i), "/hold")))
	}
	open := h2m_settle(p, m)
	for i in 0 ..< 100 {
		assert(h2i_send(p, h2m_reset(u32(201 + 2 * i))))
	}
	after := h2m_settle_to(p, m, idle + 128 * 1024 - 1)

	log.infof(
		"an HTTP/2 connection through its allocator: idle %d, after 100 requests one by one %d, with 100 open %d, after they ended %d",
		idle, sequential, open, after,
	)
	testing.expectf(t, idle < 160 * 1024, "idle: %d bytes", idle)
	// One header section is in use by now (about 21 KiB at the server's
	// limits), and kept.
	testing.expectf(t, sequential - idle < 32 * 1024, "100 requests one by one left %d bytes", sequential - idle)
	// The 120 stream records the burst added, about 0.9 KiB each with their
	// first send ring.
	testing.expectf(t, after - idle < 128 * 1024, "100 requests at once left %d bytes", after - idle)

	h2i_close(p)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect_value(t, h2m_current(m), 0)
}

// A TLS connection with one request open (curl waits on /hold): what the
// Stream, the TLS server and the HTTP/2 server hold through their allocators.
@(test)
h2_server_tls_connection_memory :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl)
	if !has_curl {
		return
	}
	m := new(H2M_Tracker, runtime.heap_allocator())
	defer free(m, runtime.heap_allocator())
	mem.tracking_allocator_init(&m.track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&m.track)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	alpn := []string{async.ALPN_H2}
	tls := async.Accept_TLS_Config {
		certificates  = {store},
		next_protos   = alpn,
		stream = {allocator = h2m_allocator(m)},
	}
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	app.tls = &tls
	h2e_app_start(&app, &r, {allocator = h2m_allocator(m), idle_timeout = time.Minute, response_timeout = time.Minute})

	job := new(H2E_Curl_Job)
	defer free(job)
	job.command = []string {
		curl, "-sS", "-k", "--http2", "--max-time", "60", "-o", "/dev/null",
		fmt.aprintf("https://127.0.0.1:%d/hold", app.port, allocator = allocator),
	}
	defer delete(job.command[len(job.command) - 1], allocator)
	worker := thread.create_and_start_with_poly_data(job, proc(job: ^H2E_Curl_Job) {
		job.exit, _, _ = h2e_execute(job.command)
	})
	began := time.tick_now()
	for !app.hold_open && time.tick_since(began) < 10 * time.Second {
		time.sleep(time.Millisecond)
	}
	// The bytes come under the bound once the handshake's buffers are
	// released, however late the host runs the server; a server that keeps
	// more than the bound fails once the 30 s hang guard passes.
	held := h2m_settle_to_unpumped(m, 240 * 1024)
	log.infof("a TLS HTTP/2 connection with one request open: %d bytes", held)
	testing.expect(t, app.hold_open, "the request reached its handler")
	testing.expectf(t, held < 240 * 1024, "%d bytes", held)

	// The server's shutdown ends curl's request, which is held until then.
	h2e_app_stop(t, &app)
	thread.join(worker)
	thread.destroy(worker)
	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil, "store destroyed")
	testing.expect_value(t, h2m_current(m), 0)
}

// A peer that drops its TCP connection with 100 requests open, every
// handler parked on /hold: each handler runs once more, closed and reset,
// the connection retires on its own, and everything it held through its
// allocator is given back.
@(test)
h2_server_releases_every_open_request_when_the_peer_drops :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	m := new(H2M_Tracker, runtime.heap_allocator())
	defer free(m, runtime.heap_allocator())
	mem.tracking_allocator_init(&m.track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&m.track)

	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {allocator = h2m_allocator(m), idle_timeout = time.Minute, response_timeout = time.Minute})
	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS))
	h2m_settle(p, m)
	OPEN :: 100
	for i in 0 ..< OPEN {
		assert(h2i_send(p, h2i_get(u32(1 + 2 * i), "/hold")))
	}
	// Every handler called, waited for as such: a quiet spell of the server's
	// memory (h2m_settle) came while a loaded host had not run the server
	// for 200 ms, with 65 of the 100 handled. 30 s is a hang guard; a request
	// the server lost is never handled and fails here.
	h2m_settle(p, m)
	settled := int(sync.atomic_load(&app.handled))
	began := time.tick_now()
	for int(sync.atomic_load(&app.handled)) < OPEN && time.tick_since(began) < 30 * time.Second {
		h2i_pump(p)
	}
	log.infof("%d of %d handled when the memory settled, all %d after %v more", settled, OPEN, int(sync.atomic_load(&app.handled)), time.tick_since(began))
	testing.expect_value(t, int(sync.atomic_load(&app.handled)), OPEN)

	h2i_close(p)
	retired := sync.sema_wait_with_timeout(&app.retired, 10 * time.Second)
	testing.expect(t, retired, "the connection retired after the peer dropped")
	if retired {
		sync.post(&app.retired)
	}
	testing.expect_value(t, int(sync.atomic_load(&app.hold_resets)), OPEN)
	testing.expect_value(t, h2m_current(m), 0)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect_value(t, h2m_current(m), 0)
}
