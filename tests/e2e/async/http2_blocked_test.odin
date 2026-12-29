package async_e2e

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

h2b_data :: proc(id: u32, payload: []u8, end := false) -> string {
	frame := make([dynamic]u8, context.temp_allocator)
	n := len(payload)
	append(&frame, u8(n >> 16), u8(n >> 8), u8(n), 0x00, 0x01 if end else 0x00)
	append(&frame, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
	append(&frame, ..payload)
	return string(frame[:])
}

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

h2b_quiet :: proc(resumes, passes, span: u64) -> bool {
	return resumes < 20 * span && passes < 40 * span
}

h2b_seconds :: proc(began: time.Tick) -> u64 {
	return max(1, u64(time.duration_seconds(time.tick_since(began)) + 0.5))
}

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
	app.send_buffer = async.SERVER_SEND_BUFFER
	h2e_app_start(&app, &r, {idle_timeout = time.Minute, response_rate_grace = time.Minute, response_timeout = 8 * time.Second})

	p := h2b_dial(app.port, 64 * 1024)
	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_WIDE + H2O_WINDOW_WIDE))
	began := time.tick_now()
	for p.frames[4] == 0 && time.tick_since(began) < 5 * time.Second {
		h2i_pump(p)
	}
	assert(h2i_send(p, h2i_get(1, "/four-free")))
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
	h2b_read_more(p, server, began)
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
	if server != nil {
		async.h2_server_shutdown(server, async.deadline_after(app.r, 30 * time.Second))
		resumes, passes, span, seconds, serving := h2b_quiet_second(server, p.socket)
		log.infof("the same, shut down: %d resumes, %d passes in the quiet second (%d s measured), %d seconds in", resumes, passes, span, seconds)
		testing.expect(t, serving, "the connection serves once shut down")
		testing.expectf(t, h2b_quiet(resumes, passes, span), "%d resumes, %d passes in %d s shut down", resumes, passes, span)
	}
	start := async.h2_server_stats(server) if server != nil else {}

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

H2B_Later :: enum {
	Answers,
	Trailers,
	Continues,
	Tunnels,
	Settings,
}

H2B_LATER_STREAMS :: 90

h2b_later :: proc(kind: H2B_Later, id: u32) -> string {
	block := make([dynamic]u8, context.temp_allocator)

	switch kind {
	case .Answers, .Settings:
		return h2i_get(id, "/hello")
	case .Trailers:
		return h2i_get(id, "/trailers-ok")
	case .Continues:
		append(&block, 0x83, 0x86, 0x04, 0x08)
		append(&block, "/nolimit")
	case .Tunnels:
		append(&block, 0x02, 0x07)
		append(&block, "CONNECT")
		append(&block, 0x86, 0x04, 0x05)
		append(&block, "/step")
		append(&block, 0x00, 0x09)
		append(&block, ":protocol")
		append(&block, 0x09)
		append(&block, "websocket")
	}

	append(&block, 0x01, 0x09)
	append(&block, "localhost")

	if kind == .Continues {
		append(&block, 0x0f, 0x14, 0x0c)
		append(&block, "100-continue")
	}

	frame := make([dynamic]u8, context.temp_allocator)
	append(&frame, 0, 0, u8(len(block)), 0x01, 0x04)
	append(&frame, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
	append(&frame, ..block[:])
	return string(frame[:])
}

h2b_full_queue_case :: proc(t: ^testing.T, kind: H2B_Later) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	app.send_buffer = async.SERVER_SEND_BUFFER
	h2e_app_start(
		&app,
		&r,
		{
			idle_timeout = time.Minute,
			response_rate_grace = time.Minute,
			response_timeout = time.Minute,
			enable_connect_protocol = true,
		},
	)
	defer end_runtime(t, &r)
	defer h2e_app_stop(t, &app)
	p := h2b_dial(app.port, 64 * 1024)
	defer h2i_close(p)
	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_WIDE + H2O_WINDOW_WIDE))
	began := time.tick_now()
	for p.frames[4] == 0 && time.tick_since(began) < 5 * time.Second do h2i_pump(p)
	assert(h2i_send(p, h2i_get(1, "/four-free")))
	server := h2e_first_server(&app, 10 * time.Second)
	if !testing.expect(t, server != nil, "the connection serves") do return
	_, _, _, _, serving := h2b_quiet_second(server, p.socket)
	testing.expect(t, serving, "the first answer fills the line")

	for n in 1 ..= H2B_LATER_STREAMS do assert(h2i_send(p, h2b_later(kind, u32(2 * n + 1))))
	if kind == .Settings do assert(h2i_send(p, H2O_SETTINGS_WIDE))
	for sync.atomic_load(&app.handled) < H2B_LATER_STREAMS + 1 {
		if !testing.expect(t, time.tick_since(began) < 40 * time.Second, "a request was not handled") do return
		time.sleep(5 * time.Millisecond)
	}
	resumes, passes, span, _, still := h2b_quiet_second(server, p.socket)
	log.infof("%v behind a full queue: %d resumes, %d passes in %d s", kind, resumes, passes, span)
	testing.expect(t, still, "the connection serves while its queue is full")
	testing.expectf(t, h2b_quiet(resumes, passes, span), "%d resumes, %d passes in %d s", resumes, passes, span)

	heads, settings := H2B_LATER_STREAMS + 1, p.frames[4]
	if kind == .Trailers do heads += H2B_LATER_STREAMS
	began = time.tick_now()
	for p.frames[1] < heads && !p.eof && time.tick_since(began) < 30 * time.Second do h2i_pump(p)
	testing.expect_value(t, p.frames[1], heads)
	testing.expect_value(t, p.frames[3], 0)
	if kind == .Settings do testing.expect(t, p.frames[4] > settings, "the new SETTINGS were acknowledged")
	if kind != .Continues do return

	for n in 1 ..= H2B_LATER_STREAMS do assert(h2i_send(p, h2b_data(u32(2 * n + 1), nil, true)))
	heads += H2B_LATER_STREAMS
	for p.frames[1] < heads && !p.eof && time.tick_since(began) < 60 * time.Second do h2i_pump(p)
	testing.expect_value(t, p.frames[1], heads)
}

h2b_frames :: proc(p: ^H2I_Raw, kind, count: int) -> bool {
	began := time.tick_now()
	for p.frames[kind] < count && !p.eof && time.tick_since(began) < 10 * time.Second do h2i_pump(p)
	return p.frames[kind] >= count
}

h2b_silent_resets_case :: proc(t: ^testing.T, newest_first: bool) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	patient := async.H2_Server_Config {
		idle_timeout     = time.Minute,
		response_timeout = time.Minute,
		settings_timeout = time.Minute,
	}
	h2e_app_start(&app, &r, patient)
	defer end_runtime(t, &r)
	defer h2e_app_stop(t, &app)
	p := h2i_dial(app.port)
	defer h2i_close(p)
	p.silent = true
	assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS_NO_WINDOW + H2I_SETTINGS_ACK))

	limits := async.H2_SERVER_DEFAULT_LIMITS
	count := 2 * (limits.pending_pings + limits.pending_settings)
	for n in 0 ..< count do assert(h2i_send(p, h2i_get(u32(2 * n + 1), "/hello")))
	testing.expect(t, h2b_frames(p, 1, count), "every answer begins")

	for n in 0 ..< count {
		stream := 2 * (count - 1 - n if newest_first else n) + 1
		assert(h2i_send(p, fmt.tprintf("\x00\x00\x04\x08\x00\x00\x00\x00%c\x00\x00\x00\x00", stream)))
		testing.expectf(t, h2b_frames(p, 3, n + 1), "stream %d is reset", stream)
	}

	server := h2e_first_server(&app, 10 * time.Second)
	if !testing.expect(t, server != nil, "the connection serves") do return
	resumes, passes, span, _, serving := h2b_quiet_second(server, p.socket)
	log.infof("%d resets unacknowledged: %d resumes, %d passes in %d s", count, resumes, passes, span)
	testing.expect(t, serving, "the connection serves while no reset is acknowledged")
	testing.expectf(t, h2b_quiet(resumes, passes, span), "%d resumes, %d passes in %d s", resumes, passes, span)

	assert(h2i_send(p, h2i_get(u32(2 * count + 1), "/hello")))
	testing.expect(t, h2b_frames(p, 1, count + 1), "a request is answered while no reset is acknowledged")
}

h2b_faults :: proc(first, count: int) -> string {
	frames := make([dynamic]u8, context.temp_allocator)
	for n in 0 ..< count {
		stream := 2 * (first + n) + 1
		append(&frames, 0, 0, 4, 8, 0, 0, 0, u8(stream >> 8), u8(stream), 0, 0, 0, 0)
	}
	return string(frames[:])
}

h2b_burst_case :: proc(t: ^testing.T, silent: bool) {
	BURSTS :: 3
	PER_BURST :: 60
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	patient := async.H2_Server_Config {
		idle_timeout     = time.Minute,
		response_timeout = time.Minute,
		settings_timeout = time.Minute,
	}
	h2e_app_start(&app, &r, patient)
	defer end_runtime(t, &r)
	defer h2e_app_stop(t, &app)
	p := h2i_dial(app.port)
	defer h2i_close(p)
	p.silent = silent
	assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS_NO_WINDOW))
	if silent do assert(h2i_send(p, H2I_SETTINGS_ACK))
	first, heads := 0, 0

	for burst in 0 ..< BURSTS {
		if silent && burst > 0 do break
		for n in 0 ..< PER_BURST do assert(h2i_send(p, h2i_get(u32(2 * (first + n) + 1), "/hello")))
		heads += PER_BURST
		if !testing.expectf(t, h2b_frames(p, 1, heads), "burst %d: %d of %d answers begin", burst, p.frames[1], heads) do return
		after := first + PER_BURST
		assert(h2i_send(p, fmt.tprintf("%s%s", h2b_faults(first, PER_BURST), h2i_get(u32(2 * after + 1), "/hello"))))
		heads += 1
		first = after + 1
		if !testing.expectf(t, h2b_frames(p, 3, (burst + 1) * PER_BURST), "burst %d: %d streams are reset", burst, p.frames[3]) do return
		if !testing.expectf(t, h2b_frames(p, 1, heads), "burst %d: the request behind the faults is answered", burst) do return
	}
}

@(test)
h2_server_answers_behind_a_burst_of_resets :: proc(t: ^testing.T) {
	h2b_burst_case(t, false)
}

@(test)
h2_server_answers_behind_a_burst_of_resets_nobody_acknowledges :: proc(t: ^testing.T) {
	h2b_burst_case(t, true)
}

@(test)
h2_server_waits_for_silent_clients_after_resets_oldest_first :: proc(t: ^testing.T) {
	h2b_silent_resets_case(t, false)
}

@(test)
h2_server_waits_for_silent_clients_after_resets_newest_first :: proc(t: ^testing.T) {
	h2b_silent_resets_case(t, true)
}

@(test)
h2_server_answers_wait_behind_a_full_queue :: proc(t: ^testing.T) {
	h2b_full_queue_case(t, .Answers)
}

@(test)
h2_server_trailers_wait_behind_a_full_queue :: proc(t: ^testing.T) {
	h2b_full_queue_case(t, .Trailers)
}

@(test)
h2_server_continues_wait_behind_a_full_queue :: proc(t: ^testing.T) {
	h2b_full_queue_case(t, .Continues)
}

@(test)
h2_server_tunnels_wait_behind_a_full_queue :: proc(t: ^testing.T) {
	h2b_full_queue_case(t, .Tunnels)
}

@(test)
h2_server_settings_wait_behind_a_full_queue :: proc(t: ^testing.T) {
	h2b_full_queue_case(t, .Settings)
}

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

@(test)
h2_server_ends_an_outbound_flood_its_peer_never_reads :: proc(t: ^testing.T) {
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
			limits.unproductive_frames = 0
		}
		config := async.H2_Server_Config {
			allocator           = h2m_allocator(m),
			limits              = limits,
			idle_timeout        = time.Minute,
			response_timeout    = time.Second,
			write_timeout       = time.Second,
			response_rate_grace = time.Minute,
		}
		if requests && !budget {
			config.response_idle_timeout = time.Second
			config.idle_timeout = time.Second
		}
		app.send_buffer = async.SERVER_SEND_BUFFER
		h2e_app_start(&app, &r, config)
		p := h2b_dial(app.port, 64 * 1024 if requests else 4096)
		_ = net.set_option(p.socket, .Send_Timeout, 100 * time.Millisecond)
		assert(h2i_send(p, H2I_PREFACE + H2I_SETTINGS))
		began := time.tick_now()
		for p.frames[4] == 0 && time.tick_since(began) < 5 * time.Second {
			h2i_pump(p)
		}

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
	for acked && p.frames[6] == 0 && !p.eof && time.tick_since(began) < 150 * time.Second {
		h2i_pump(p)
	}
	acked = acked && p.frames[6] > 0
	if testing.expect(t, server != nil, "the connection serves") {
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
