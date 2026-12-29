package async_e2e

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:testing"
import "core:time"
import async "shared:async"

H2H_STREAMS :: 100
H2H_BODY :: 256 << 10

h2h_body: []u8

H2H_RESPONSE_TIMEOUT :: 4 * async.H2_DEFAULT_RESPONSE_TIMEOUT when .Address in ODIN_SANITIZER_FLAGS else 0

H2H_Gather :: struct {
	waiting:  [H2H_STREAMS]async.Deferred_Producer,
	arrived:  int,
	complete: bool,
}

h2h_gather: H2H_Gather

h2h_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	path := async.request_path(r)
	n := len(h2h_body)
	if strings.has_prefix(path, "/size/") {
		n, _ = strconv.parse_int(path[len("/size/"):])
	}
	if path == "/gather" && !h2h_gather.complete {
		g := &h2h_gather
		if r.user != nil {
			return .Waiting
		}
		if g.arrived + 1 < H2H_STREAMS {
			producer, error := async.request_defer(r)
			assert(error == nil)
			g.waiting[g.arrived] = producer
			g.arrived += 1
			r.user = rawptr(uintptr(g.arrived))
			return .Waiting
		}
		g.complete = true
		for &producer in g.waiting[:g.arrived] {
			_ = async.deferred_producer_complete(&producer)
			async.deferred_producer_release(&producer)
		}
	}
	_ = async.response_bytes(w, .OK, h2h_body[:min(n, len(h2h_body))])

	return .Done
}

h2h_run :: proc(t: ^testing.T, tls: bool) {
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	site.app.handler = h2h_handler
	started := false
	if tls {
		started = uc_site_start(
			t,
			site,
			&r,
			{.HTTP2},
			http2 = {response_timeout = H2H_RESPONSE_TIMEOUT},
			memory_limit = US_LARGE_ANSWERS_MEMORY,
		)
	} else {
		us_runtime(&r)
		if added, roots_error := async.cert_pool_parse(&site.roots, H3E_CERT); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		assert(async.h3_pool_init(&site.pool, {}) == nil)
		config := async.Server_Config {
			protocols    = {.HTTP2},
			http2        = {response_timeout = H2H_RESPONSE_TIMEOUT},
			memory_limit = US_LARGE_ANSWERS_MEMORY,
		}
		started = us_start(t, &site.app, &r, config)
	}
	if !started {
		uc_site_stop(t, site)
		return
	}
	limits := async.H2_CLIENT_DEFAULT_LIMITS
	limits.streams = H2H_STREAMS
	configs := [?]async.Client_Config{{protocols = {.HTTP2}, http2 = {limits = limits}}}
	if tls {
		configs[0].dial = uc_dial(site.app.port, &site.roots)
	} else {
		configs[0].dial = {host = "127.0.0.1", port = site.app.port}
	}
	jobs := make([]UC_Job, H2H_STREAMS, runtime.heap_allocator())
	defer delete(jobs, runtime.heap_allocator())
	h2h_gather = {}
	for &j in jobs {
		j = {method = .GET, path = "/gather", timeout = 120 * time.Second}
	}
	run := UC_Runner {
		port      = site.app.port,
		configs   = configs[:],
		jobs      = jobs,
		cleartext = !tls,
	}
	began := time.tick_now()
	uc_run(t, &run, &r)
	log.infof("tls %v: %d responses of %d octets in %v", tls, H2H_STREAMS, H2H_BODY, time.tick_since(began))
	complete := 0
	for &j, i in jobs {
		ok := j.error == nil && j.status == 200 && len(j.received) == H2H_BODY
		ok = ok && string(j.received[:]) == string(h2h_body[:H2H_BODY])
		testing.expectf(t, ok, "job %d: %v %d %d octets (%v)", i, j.error, j.status, len(j.received), j.failure)
		complete += int(ok)
	}
	testing.expect_value(t, complete, H2H_STREAMS)
	uc_free(&run)
	uc_site_stop(t, site)
}

@(test)
h2_hundred_concurrent_responses :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	defer free_all(context.temp_allocator)
	h2h_body = ub_fill(H2H_BODY)
	defer delete(h2h_body, runtime.heap_allocator())
	h2h_run(t, false)
	h2h_run(t, true)
}

@(test)
h2_server_serves_a_hundred_curl_transfers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl)
	if !has_curl {
		return
	}
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {response_timeout = 60 * time.Second})
	base := fmt.tprintf("http://127.0.0.1:%d", app.port)
	command := make([dynamic]string, context.temp_allocator)
	append(
		&command,
		curl,
		"-sS",
		"--http2-prior-knowledge",
		"--max-time",
		"60",
		"-Z",
		"--parallel-max",
		fmt.tprint(H2H_STREAMS),
		"-w",
		"%{http_version} %{response_code} %{size_download}\n",
	)
	for _ in 0 ..< H2H_STREAMS {
		append(&command, "-o", "/dev/null", fmt.tprintf("%s/big", base))
	}
	began := time.tick_now()
	code, output, ok := h2e_execute(command[:])
	log.infof("curl: %d transfers of %d octets in %v", H2H_STREAMS, H2E_BIG, time.tick_since(began))
	testing.expectf(t, ok && code == 0, "curl: %d %s", code, output[:min(len(output), 400)])
	want := fmt.tprintf("2 200 %d\n", H2E_BIG)
	testing.expectf(t, strings.count(output, want) == H2H_STREAMS, "%d HTTP/2 200 responses of 1 MiB: %d", H2H_STREAMS, strings.count(output, want))
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expectf(t, app.conn_count == 1, "the transfers shared one connection: %d", app.conn_count)
	log.infof("connections %d, first: %v", app.conn_count, app.final[0])
}

H2H_SEQUENCE_STREAMS :: 20_000

h2h_sequence_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	if !async.request_closed(r) {
		_ = async.response_text(w, .OK, "Hello, World!")
	}
	return .Done
}

h2h_sequence_request :: proc(out: ^[dynamic]u8, id: u32) {
	block := "\x82\x86\x04\x06/hello\x01\x09localhost"
	append(out, 0, 0, u8(len(block)), 1, 5, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
	append(out, block)
}

@(test)
h2_hundred_streams_in_sequence_are_never_refused :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	app.handler = h2h_sequence_handler
	if !us_start(t, app, &r, {protocols = {.HTTP2}}) {
		end_runtime(t, &r)
		return
	}
	socket, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(dialed == nil)
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	out := make([dynamic]u8, runtime.heap_allocator())
	defer delete(out)
	append(&out, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	append(&out, "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x3f\xff\xff\xff")
	append(&out, "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x3f\xfe\x00\x00")
	next := u32(1)
	opened, ended, refused, other_resets, goaway := 0, 0, 0, 0, false
	for opened < H2H_STREAMS {
		h2h_sequence_request(&out, next)
		next += 2
		opened += 1
	}
	input := make([]u8, 1 << 16, runtime.heap_allocator())
	defer delete(input, runtime.heap_allocator())
	have := 0
	loop: for ended + refused + other_resets < H2H_SEQUENCE_STREAMS {
		if len(out) > 0 {
			sent, send_error := net.send_tcp(socket, out[:])
			if !testing.expectf(t, send_error == nil && sent == len(out), "send: %v", send_error) {
				break
			}
			clear(&out)
		}
		n, error := net.recv_tcp(socket, input[have:])
		if !testing.expectf(t, error == nil && n > 0, "recv: %d %v", n, error) {
			break
		}
		have += n
		at := 0
		for have - at >= 9 {
			length := int(input[at]) << 16 | int(input[at + 1]) << 8 | int(input[at + 2])
			if have - at < 9 + length {
				break
			}
			kind, flags := input[at + 3], input[at + 4]
			payload := input[at + 9:at + 9 + length]
			closed := false
			switch kind {
			case 0, 1:
				closed = flags & 1 != 0
				ended += int(closed)
			case 3:
				code := u32(payload[0]) << 24 | u32(payload[1]) << 16 | u32(payload[2]) << 8 | u32(payload[3])
				closed = true
				if code == 7 {
					refused += 1
				} else {
					other_resets += 1
				}
			case 4:
				if flags & 1 == 0 {
					append(&out, "\x00\x00\x00\x04\x01\x00\x00\x00\x00")
				}
			case 7:
				goaway = true
				break loop
			}
			if closed && opened < H2H_SEQUENCE_STREAMS {
				h2h_sequence_request(&out, next)
				next += 2
				opened += 1
			}
			at += 9 + length
		}
		copy(input, input[at:have])
		have -= at
	}
	e2e_close_tcp(socket)
	us_stop(t, app)
	testing.expect(t, !goaway, "no GOAWAY")
	testing.expect_value(t, refused, 0)
	testing.expect_value(t, other_resets, 0)
	testing.expect_value(t, ended, H2H_SEQUENCE_STREAMS)
	end_runtime(t, &r)
}
