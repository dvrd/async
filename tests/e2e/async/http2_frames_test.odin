package async_e2e

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:net"
import "core:strconv"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import http "shared:async/http"

H2F_Count :: struct {
	frames, empty, bytes, largest, full: int,
}

h2f_count :: proc(c: ^H2F_Count, length: int) {
	if length == 0 {
		c.empty += 1
		return
	}
	c.frames += 1
	c.bytes += length
	c.largest = max(c.largest, length)
	if length >= 16384 {
		c.full += 1
	}
}

H2F_Parser :: struct {
	tls:    bool,
	skip:   int,
	header: [9]u8,
	have:   int,
	left:   int,
	count:  H2F_Count,
	updates: int,
}

h2f_parse :: proc(p: ^H2F_Parser, data: []u8) {
	i := 0
	for i < len(data) {
		if p.skip > 0 {
			n := min(p.skip, len(data) - i)
			p.skip -= n
			i += n
			continue
		}
		if p.left > 0 {
			n := min(p.left, len(data) - i)
			p.left -= n
			i += n
			continue
		}
		p.header[p.have] = data[i]
		p.have += 1
		i += 1
		if p.tls && p.have == 5 {
			length := int(p.header[3]) << 8 | int(p.header[4])
			if p.header[0] == 23 {
				h2f_count(&p.count, length)
			}
			p.left = length
			p.have = 0
		} else if !p.tls && p.have == 9 {
			length := int(p.header[0]) << 16 | int(p.header[1]) << 8 | int(p.header[2])
			if p.header[3] == 0 {
				h2f_count(&p.count, length)
			} else if p.header[3] == 8 {
				p.updates += 1
			}
			p.left = length
			p.have = 0
		}
	}
}

@(test)
h2_server_facade_fills_data_frames :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})

	p := new(H2E_Raw, runtime.heap_allocator())
	defer free(p, runtime.heap_allocator())
	socket, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(dialed == nil)
	p.socket = socket
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	hello := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
		"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x7f\xff\xff\xff" +
		"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\x00\x00" +
		"\x00\x00\x13\x01\x05\x00\x00\x00\x01" +
		"\x82\x86\x04\x04/big\x01\x09localhost"
	sent, send_error := net.send_tcp(socket, transmute([]u8)hello)
	testing.expect(t, send_error == .None && sent == len(hello), "preface, SETTINGS and the request sent")

	settings_ack := "\x00\x00\x00\x04\x01\x00\x00\x00\x00"
	count: H2F_Count
	ended := false
	for !ended {
		frame, ok := h2e_raw_frame(p)
		if !ok {
			break
		}
		switch {
		case frame.kind == 4 && frame.flags & 1 == 0:
			_, _ = net.send_tcp(socket, transmute([]u8)settings_ack)
		case frame.kind == 0 && frame.stream == 1:
			h2f_count(&count, len(frame.payload))
			ended = frame.flags & 1 != 0
		}
		free_all(context.temp_allocator)
	}
	goaway := "\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00"
	_, _ = net.send_tcp(socket, transmute([]u8)goaway)
	e2e_close_tcp(socket)
	log.infof("server facade: %d DATA frames (and %d empty) for %d bytes, the largest %d", count.frames, count.empty, count.bytes, count.largest)
	testing.expect(t, ended, "the response ended")
	testing.expect_value(t, count.bytes, H2E_BIG)
	testing.expect_value(t, count.largest, H2E_CHUNK)
	testing.expect_value(t, count.frames, H2E_BIG / H2E_CHUNK)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

H2F_UPLOAD :: 65536

H2F_Sink :: struct {
	listener: net.TCP_Socket,
	worker:   ^thread.Thread,
	count:    H2F_Count,
	ended:    bool,
}

h2f_sink_serve :: proc(p: ^H2F_Sink) {
	conn, _, accepted := e2e_accept_tcp(p.listener)
	if accepted != nil {
		return
	}
	defer e2e_close_tcp(conn)
	_ = net.set_option(conn, .Receive_Timeout, 10 * time.Second)
	open := [?]u8 {
		0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0x7f, 0xff, 0xff, 0xff,
		0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7f, 0xff, 0, 0,
	}
	_, _ = net.send_tcp(conn, open[:])
	raw := new(H2E_Raw, runtime.heap_allocator())
	defer free(raw, runtime.heap_allocator())
	raw.socket = conn
	for raw.have < 24 {
		n, error := net.recv_tcp(conn, raw.input[raw.have:])
		if error != nil || n <= 0 {
			return
		}
		raw.have += n
	}
	copy(raw.input[:], raw.input[24:raw.have])
	raw.have -= 24
	answered := false
	for {
		frame, ok := h2e_raw_frame(raw)
		if !ok {
			break
		}
		switch {
		case frame.kind == 4 && frame.flags & 1 == 0:
			ack := [9]u8{0, 0, 0, 4, 1, 0, 0, 0, 0}
			_, _ = net.send_tcp(conn, ack[:])
		case frame.kind == 0 && frame.stream == 1:
			h2f_count(&p.count, len(frame.payload))
			if frame.flags & 1 != 0 {
				p.ended = true
			}
		case frame.kind == 1 && frame.stream == 1 && frame.flags & 1 != 0:
			p.ended = true
		}
		free_all(context.temp_allocator)
		if p.ended && !answered {
			answered = true
			response := [10]u8{0, 0, 1, 1, 0x5, 0, 0, 0, 1, 0x88}
			_, _ = net.send_tcp(conn, response[:])
		}
	}
}

h2f_upload_step :: proc(h: ^H2C) -> bool {
	return h2c_fetch_step(h, cast(^H2C_Fetch)h.user)
}

@(test)
h2_client_facade_fills_data_frames :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2c_runtime(&r)
	listener, port := loopback_listener()
	sink := new(H2F_Sink, runtime.heap_allocator())
	defer free(sink, runtime.heap_allocator())
	sink.listener = listener
	sink.worker = thread.create_and_start_with_poly_data(sink, h2f_sink_serve)

	fetch: H2C_Fetch
	h2c_fetch_init(&fetch, .POST, fmt.tprintf("http://127.0.0.1:%d/upload", port))
	upload := make([]u8, H2F_UPLOAD, runtime.heap_allocator())
	defer delete(upload, runtime.heap_allocator())
	for &c, i in upload {
		c = u8('a' + i % 23)
	}
	fetch.upload = upload
	fetch.content_length = H2F_UPLOAD
	client := new(H2C, runtime.heap_allocator())
	defer free(client, runtime.heap_allocator())
	h2c_run(t, &r, client, port, {}, h2f_upload_step, &fetch)
	thread.join(sink.worker)
	thread.destroy(sink.worker)
	net.close(listener)
	end_runtime(t, &r)

	log.infof("client facade: %d DATA frames (and %d empty) for %d bytes, the largest %d", sink.count.frames, sink.count.empty, sink.count.bytes, sink.count.largest)
	testing.expectf(t, fetch.done && fetch.error == nil, "the upload: %v %v", fetch.error, fetch.failure)
	testing.expect_value(t, fetch.status, 200)
	testing.expect(t, sink.ended, "the upload ended")
	testing.expect_value(t, sink.count.bytes, H2F_UPLOAD)
	testing.expect_value(t, sink.count.largest, 16384)
	testing.expectf(t, sink.count.frames == 4 || sink.count.frames == 5, "%d DATA frames", sink.count.frames)
	h2c_fetch_free(&fetch)
}

H2F_BIG :: 16 << 20
H2F_RECORDS :: 1300
H2F_PATIENCE :: 60 * time.Second
H2F_EXCHANGE :: 38 * time.Second

h2f_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	received := cast(^int)r.user
	if async.request_closed(r) {
		if received != nil {
			free(received, runtime.heap_allocator())
			r.user = nil
		}
		return .Done
	}
	if us_route(async.request_path(r)) == .Big {
		_ = async.response_bytes(w, .OK, app.big)
		return .Done
	}
	if received == nil {
		received = new(int, runtime.heap_allocator())
		r.user = received
	}
	buffer: [16384]u8
	for {
		n, error := async.request_body_read(r, buffer[:])
		switch error {
		case nil:
			received^ += n
			continue
		case .Pending:
			return .Waiting
		case .EOF:
		case:
			return .Done
		}
		break
	}
	out: [32]u8
	_ = async.response_text(w, .OK, fmt.bprint(out[:], received^))
	free(received, runtime.heap_allocator())
	r.user = nil

	return .Done
}

H2F_Proxy :: struct {
	tls:        bool,
	listener:   net.TCP_Socket,
	port:       int,
	target:     int,
	worker:     ^thread.Thread,
	up, down:   H2F_Parser,
}

H2F_Pump :: struct {
	from, to: net.TCP_Socket,
	parser:   ^H2F_Parser,
}

h2f_pump :: proc(p: ^H2F_Pump) {
	buffer := make([]u8, 65536, runtime.heap_allocator())
	defer delete(buffer, runtime.heap_allocator())
	for {
		n, error := net.recv_tcp(p.from, buffer)
		if error != nil || n <= 0 {
			break
		}
		h2f_parse(p.parser, buffer[:n])
		if _, sent := net.send_tcp(p.to, buffer[:n]); sent != nil {
			break
		}
	}
	_ = net.shutdown(p.to, .Send)
}

h2f_proxy_serve :: proc(p: ^H2F_Proxy) {
	client, _, accepted := e2e_accept_tcp(p.listener)
	if accepted != nil {
		return
	}
	defer net.close(client)
	server, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, p.target})
	if dialed != nil {
		return
	}
	defer net.close(server)
	p.up.tls, p.down.tls = p.tls, p.tls
	if !p.tls {
		p.up.skip = 24
	}
	down := H2F_Pump{server, client, &p.down}
	downstream := thread.create_and_start_with_poly_data(&down, h2f_pump)
	up := H2F_Pump{client, server, &p.up}
	h2f_pump(&up)
	thread.join(downstream)
	thread.destroy(downstream)
}

H2F_Transfer :: struct {
	label:          string,
	get, post:      time.Duration,
	got, posted:    bool,
	frames:         ^H2F_Proxy,
}

H2F_Exchanges :: enum {
	Both,
	Get,
	Post,
}

h2f_transfer :: proc(
	t: ^testing.T,
	tls: bool,
	proxied: bool,
	body: []u8,
	exchanges := H2F_Exchanges.Both,
) -> (
	result: H2F_Transfer,
) {
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	site.app.handler = h2f_handler
	site.app.big = body
	us_runtime(&r)
	if added, roots_error := async.cert_pool_parse(&site.roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	assert(async.h3_pool_init(&site.pool, {}) == nil)
	config := async.Server_Config {
		memory_limit = US_LARGE_ANSWERS_MEMORY,
		protocols = {.HTTP2},
		http2     = {
			max_request_body_bytes = http.MAX_BODY_SIZE,
			idle_timeout = H2F_PATIENCE,
			settings_timeout = H2F_PATIENCE,
			body_timeout = H2F_PATIENCE,
			response_timeout = H2F_PATIENCE,
		},
	}
	if tls {
		config.tls = us_tls(&site.app)
		config.protocols = {.HTTP1, .HTTP2}
	}
	if !us_start(t, &site.app, &r, config) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	proxy: ^H2F_Proxy
	if proxied {
		proxy = new(H2F_Proxy, runtime.heap_allocator())
		proxy.listener, proxy.port = loopback_listener()
		proxy.target = port
		proxy.tls = tls
		proxy.worker = thread.create_and_start_with_poly_data(proxy, h2f_proxy_serve)
		port = proxy.port
	}
	dial := uc_dial(port, &site.roots) if tls else async.Dial_Config{host = "127.0.0.1", port = port}
	configs := [?]async.Client_Config {
		{
			dial = dial,
			protocols = {.HTTP2},
			http2 = {max_response_body_bytes = http.MAX_BODY_SIZE, settings_timeout = H2F_PATIENCE},
		},
	}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/big", timeout = H2F_EXCHANGE},
		{client = 0, method = .POST, path = "/sink", body = body, timeout = H2F_EXCHANGE, after = 1},
	}
	selected := jobs[:]
	switch exchanges {
	case .Both:
	case .Get:
		selected = jobs[:1]
	case .Post:
		jobs[1].after = 0
		selected = jobs[1:]
	}
	run := UC_Runner {
		port      = port,
		configs   = configs[:],
		jobs      = selected,
		cleartext = !tls,
	}
	uc_run(t, &run, &r)
	get, post := &jobs[0], &jobs[1]
	if exchanges != .Post {
		result.got = get.error == nil && get.status == 200 && len(get.received) == len(body)
		testing.expectf(t, result.got, "GET /big: %v %d, %d bytes (%v)", get.error, get.status, len(get.received), get.failure)
		result.get = time.tick_diff(get.began, get.ended)
	}
	if exchanges != .Get {
		answer, _ := strconv.parse_int(string(post.received[:]))
		result.posted = post.error == nil && post.status == 200 && answer == len(body)
		testing.expectf(t, result.posted, "POST /sink: %v %d, %q (%v)", post.error, post.status, string(post.received[:]), post.failure)
		result.post = time.tick_diff(post.began, post.ended)
	}
	uc_free(&run)
	if proxy != nil {
		thread.join(proxy.worker)
		thread.destroy(proxy.worker)
		net.close(proxy.listener)
		result.frames = proxy
	}
	site.app.big = nil
	uc_site_stop(t, site)

	return
}

@(test)
h2_unified_transfers_fill_data_frames :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	body := ub_fill(H2F_BIG)
	defer delete(body, runtime.heap_allocator())

	counted := h2f_transfer(t, false, true, body)
	if counted.frames != nil {
		down, up := counted.frames.down.count, counted.frames.up.count
		log.infof(
			"TCP through the proxy: responses %d DATA frames (largest %d, %d empty), upload %d DATA frames (largest %d, %d empty)",
			down.frames, down.largest, down.empty, up.frames, up.largest, up.empty,
		)
		log.infof(
			"TCP through the proxy: %d WINDOW_UPDATEs toward the server, %d toward the client",
			counted.frames.up.updates, counted.frames.down.updates,
		)
		testing.expectf(t, counted.frames.up.updates <= 64, "%d WINDOW_UPDATEs for the response", counted.frames.up.updates)
		testing.expectf(t, counted.frames.down.updates <= 330, "%d WINDOW_UPDATEs for the upload", counted.frames.down.updates)
		answer := len(fmt.tprint(H2F_BIG))
		testing.expect_value(t, down.bytes, H2F_BIG + answer)
		testing.expect_value(t, down.largest, 16384)
		testing.expect_value(t, down.frames, H2F_BIG / 16384 + 1)
		testing.expect_value(t, up.bytes, H2F_BIG)
		testing.expect_value(t, up.largest, 16384)
		testing.expectf(t, up.frames == H2F_BIG / 16384 || up.frames == H2F_BIG / 16384 + 1, "upload: %d DATA frames", up.frames)
		free(counted.frames, runtime.heap_allocator())
	}
	for exchanges in ([]H2F_Exchanges{.Get, .Post}) {
		records := h2f_transfer(t, true, true, body, exchanges)
		if records.frames == nil {
			continue
		}
		toward := records.frames.down.count if exchanges == .Get else records.frames.up.count
		log.infof(
			"TLS through the proxy, %v: %d application data records toward the receiver (%d full, largest %d)",
			exchanges, toward.frames, toward.full, toward.largest,
		)
		testing.expectf(t, toward.frames <= H2F_RECORDS, "%v: %d records toward the receiver", exchanges, toward.frames)
		testing.expectf(t, toward.full >= H2F_BIG / 16384, "%v: %d full records", exchanges, toward.full)
		free(records.frames, runtime.heap_allocator())
	}
	for tls in ([]bool{false, true}) {
		timed := h2f_transfer(t, tls, false, body)
		log.infof("%s: 16 MiB response in %v, 16 MiB upload in %v", "TLS" if tls else "TCP", timed.get, timed.post)
	}
}

H2F_SMALL :: 1024
H2F_SMALL_COUNT :: 1000

h2f_small :: proc(t: ^testing.T, tls: bool) -> time.Duration {
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	body := ub_fill(H2F_SMALL)
	defer delete(body, runtime.heap_allocator())
	site.app.handler = h2f_handler
	site.app.big = body
	us_runtime(&r)
	if added, roots_error := async.cert_pool_parse(&site.roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	assert(async.h3_pool_init(&site.pool, {}) == nil)
	config := async.Server_Config {
		protocols = {.HTTP2},
	}
	if tls {
		config.tls = us_tls(&site.app)
		config.protocols = {.HTTP1, .HTTP2}
	}
	if !us_start(t, &site.app, &r, config) {
		uc_site_stop(t, site)
		return 0
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots) if tls else async.Dial_Config{host = "127.0.0.1", port = port}
	configs := [?]async.Client_Config{{dial = dial, protocols = {.HTTP2}}}
	jobs := make([]UC_Job, H2F_SMALL_COUNT, runtime.heap_allocator())
	defer delete(jobs, runtime.heap_allocator())
	for &j, i in jobs {
		j = {client = 0, method = .GET, path = "/big", after = i}
	}
	run := UC_Runner {
		port      = port,
		configs   = configs[:],
		jobs      = jobs,
		cleartext = !tls,
	}
	uc_run(t, &run, &r)
	whole := 0
	for &j in jobs {
		if j.error == nil && j.status == 200 && len(j.received) == H2F_SMALL {
			whole += 1
		}
	}
	testing.expect_value(t, whole, H2F_SMALL_COUNT)
	elapsed := time.tick_diff(jobs[0].began, jobs[H2F_SMALL_COUNT - 1].ended)
	uc_free(&run)
	site.app.big = nil
	uc_site_stop(t, site)

	return elapsed
}

@(test)
h2_unified_small_responses_in_sequence :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	for tls in ([]bool{false, true}) {
		elapsed := h2f_small(t, tls)
		log.infof("%s: %d sequential 1 KiB responses in %v", "TLS" if tls else "TCP", H2F_SMALL_COUNT, elapsed)
	}
}

H2F_BURST :: 64

@(test)
h2_server_writes_a_burst_of_responses_together :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})

	p := new(H2E_Raw, runtime.heap_allocator())
	defer free(p, runtime.heap_allocator())
	socket, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(dialed == nil)
	p.socket = socket
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	burst := make([dynamic]u8, context.temp_allocator)
	append(&burst, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	append(&burst, "\x00\x00\x00\x04\x00\x00\x00\x00\x00")
	block := "\x82\x86\x04\x06/hello\x01\x09localhost"
	for i in 0 ..< H2F_BURST {
		id := u32(2 * i + 1)
		append(&burst, 0, 0, u8(len(block)), 1, 5, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
		append(&burst, block)
	}
	sent, send_error := net.send_tcp(socket, burst[:])
	testing.expect(t, send_error == .None && sent == len(burst), "the requests sent at once")

	settings_ack := "\x00\x00\x00\x04\x01\x00\x00\x00\x00"
	ended := 0
	for ended < H2F_BURST {
		frame, ok := h2e_raw_frame(p)
		if !ok {
			break
		}
		switch {
		case frame.kind == 4 && frame.flags & 1 == 0:
			_, _ = net.send_tcp(socket, transmute([]u8)settings_ack)
		case (frame.kind == 0 || frame.kind == 1) && frame.flags & 1 != 0:
			ended += 1
		}
		free_all(context.temp_allocator)
	}
	goaway := "\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00"
	_, _ = net.send_tcp(socket, transmute([]u8)goaway)
	e2e_close_tcp(socket)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	stats := app.final[0]
	log.infof("%d responses: %d writes of %d octets in %d passes", ended, stats.writes, stats.bytes_sent, stats.passes)
	testing.expect_value(t, ended, H2F_BURST)
	testing.expectf(t, stats.writes <= 8, "%d responses in %d writes", H2F_BURST, stats.writes)
}
