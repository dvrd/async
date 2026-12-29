package async_e2e

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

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

h2m_reset :: proc(id: u32) -> string {
	frame := make([dynamic]u8, context.temp_allocator)
	append(&frame, 0, 0, 4, 0x03, 0)
	append(&frame, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
	append(&frame, 0, 0, 0, 8)
	return string(frame[:])
}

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

h2m_settle_to :: proc(p: ^H2I_Raw, m: ^H2M_Tracker, limit: int) -> int {
	began := time.tick_now()
	for h2m_current(m) > limit && time.tick_since(began) < 30 * time.Second {
		h2i_pump(p)
	}
	return h2m_settle(p, m)
}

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

h2m_settle_to_unpumped :: proc(m: ^H2M_Tracker, limit: int) -> int {
	began := time.tick_now()
	for h2m_current(m) > limit && time.tick_since(began) < 30 * time.Second {
		time.sleep(time.Millisecond)
	}
	return h2m_settle_unpumped(m)
}

H2M_STREAMS_RESERVED_BEFORE :: 8
H2M_STREAM_CELL_BYTES :: 1024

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
	kept := async.H2_SPARE_BLOCKS * async.REQUEST_BLOCK_BYTES
	sequential := h2m_settle_to(p, m, idle + 24 * 1024 + kept - 1)

	for i in 0 ..< 100 {
		assert(h2i_send(p, h2i_get(u32(201 + 2 * i), "/hold")))
	}
	open := h2m_settle(p, m)
	for i in 0 ..< 100 {
		assert(h2i_send(p, h2m_reset(u32(201 + 2 * i))))
	}
	grown := (H2M_STREAMS_RESERVED_BEFORE - async.H2_STREAMS_INITIAL) * H2M_STREAM_CELL_BYTES
	after := h2m_settle_to(p, m, idle + 128 * 1024 + kept + grown - 1)

	log.infof(
		"an HTTP/2 connection through its allocator: idle %d, after 100 requests one by one %d, with 100 open %d, after they ended %d",
		idle, sequential, open, after,
	)
	testing.expectf(t, idle < 160 * 1024, "idle: %d bytes", idle)
	testing.expectf(
		t,
		sequential - idle < 24 * 1024 + kept,
		"100 requests one by one left %d bytes",
		sequential - idle,
	)
	testing.expectf(
		t,
		after - idle < 128 * 1024 + kept + grown,
		"100 requests at once left %d bytes",
		after - idle,
	)

	h2i_close(p)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect_value(t, h2m_current(m), 0)
}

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
	held := h2m_settle_to_unpumped(m, 240 * 1024)
	log.infof("a TLS HTTP/2 connection with one request open: %d bytes", held)
	testing.expect(t, app.hold_open, "the request reached its handler")
	testing.expectf(t, held < 240 * 1024, "%d bytes", held)

	h2e_app_stop(t, &app)
	thread.join(worker)
	thread.destroy(worker)
	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil, "store destroyed")
	testing.expect_value(t, h2m_current(m), 0)
}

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
