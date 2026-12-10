package async_e2e

// The size of the DATA frames the HTTP/2 facades write: the server facade
// answering a raw client, the client facade uploading to a raw server, and the
// unified server and client moving 16 MiB each way over TCP (through a proxy
// that counts the frames) and TLS. Each frame carries as much as the peer's
// SETTINGS_MAX_FRAME_SIZE, the flow-control windows and the queued chunk
// allow: 16384 bytes by default, not the 247 a 256-byte control slot held.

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

// The DATA frames one direction carried: those with a payload, and the empty
// ones (an END_STREAM sent after the last payload went out); full counts those
// of at least 16384 bytes (for TLS records: of at least 16384 bytes of
// ciphertext, so a record that carries 16384 bytes of plaintext).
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

// Parses a byte stream of frames as it passes, after skip bytes (the client
// preface), and counts its DATA frames; with tls, it parses TLS records
// instead and counts the application data records (count.frames, and the
// ciphertext bytes they carry).
H2F_Parser :: struct {
	tls:    bool,
	skip:   int,
	header: [9]u8,
	have:   int,
	left:   int,
	count:  H2F_Count,
	// Without tls: the WINDOW_UPDATE frames.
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

// --- the server facade, read by a raw client ---

// GET /big (H2E_BIG bytes, submitted in H2E_CHUNK chunks) from a raw client
// that opens both windows wide: every DATA frame but the last is full.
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
	// Preface; SETTINGS_INITIAL_WINDOW_SIZE 2^31-1; a connection WINDOW_UPDATE
	// of 0x7fff0000; GET /big on stream 1 (END_STREAM | END_HEADERS).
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

// --- the client facade, read by a raw server ---

H2F_UPLOAD :: 65536

H2F_Sink :: struct {
	listener: net.TCP_Socket,
	worker:   ^thread.Thread,
	count:    H2F_Count,
	ended:    bool,
}

// Opens both windows wide, counts the DATA frames of stream 1 until its
// END_STREAM, answers 200 and reads until the client closes.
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
	// The client preface, before the first frame.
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
			// :status 200 (static index 8), END_STREAM | END_HEADERS, stream 1.
			response := [10]u8{0, 0, 1, 1, 0x5, 0, 0, 0, 1, 0x88}
			_, _ = net.send_tcp(conn, response[:])
		}
	}
}

h2f_upload_step :: proc(h: ^H2C) -> bool {
	return h2c_fetch_step(h, cast(^H2C_Fetch)h.user)
}

// A POST of H2F_UPLOAD bytes to a raw server that opens both windows wide:
// every DATA frame but the last is full.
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
	// Four full frames, but for the connection's initial 65535-byte window:
	// the client may begin before the SETTINGS and WINDOW_UPDATE that widen
	// it arrive, and then sends the last byte of that window apart.
	testing.expectf(t, sink.count.frames == 4 || sink.count.frames == 5, "%d DATA frames", sink.count.frames)
	h2c_fetch_free(&fetch)
}

// --- the unified server and client, 16 MiB each way ---

H2F_BIG :: 16 << 20
// The TLS records a 16 MiB transfer may take toward its receiver: 1024 full
// ones carry the payload; with the headers, control frames and the records a
// write ends before the next frame is queued they made 1043 to 1099 in all on
// macOS and up to 1158 in a Linux container with v0.7.0's windows, and with
// plan 079's growing stream windows 1039 to 1043 for the response and 1146 to
// 1160 for the upload on macOS (the server's stream window grows from 64 KiB,
// so the client's upload waits for credit more often at first). 1300 leaves a
// margin over that, far below the 2058 to 2063 of a write per header and per
// payload.
H2F_RECORDS :: 1300
// The transfers' timeouts. The facades' defaults (a 5 s response_timeout
// bounds a stalled write, a 10 s settings_timeout the SETTINGS ACK) assume a
// peer that keeps up; on a loaded machine, or under the address sanitizer, a
// task can wait longer than that for a worker, and the server then closes
// the connection (the client's write fails with EPIPE). Each exchange still
// ends within uc_run's 40 s.
H2F_PATIENCE :: 60 * time.Second
H2F_EXCHANGE :: 38 * time.Second

// GET /big answers app.big; POST /sink reads the body and answers its length.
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
		_ = async.response_bytes(w, 200, app.big)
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
	_ = async.response_text(w, 200, fmt.bprint(out[:], received^))
	free(received, runtime.heap_allocator())
	r.user = nil

	return .Done
}

// A TCP proxy for one connection that counts the DATA frames each way, or
// with tls the application data records.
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

// Which exchanges h2f_transfer runs.
H2F_Exchanges :: enum {
	Both,
	Get,
	Post,
}

// GET /big, then POST /sink with as many bytes, over one unified client; or
// only one of them.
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

// The unified server answers 16 MiB and the unified client uploads 16 MiB
// over TCP (prior knowledge) and TLS. The times are logged; over TCP a proxy
// counts the DATA frames with a payload: each one full, but for the short
// answer to the upload and the window split of h2_client_facade_fills_data_frames.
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
		// The receivers return credit in batches of half their window, on
		// the connection and the stream, and a stream's window grows while it
		// is read (plan 079). The client's budget is 16 MiB and its stream
		// grows from 64 KiB to 4 MiB: 23 for the 16 MiB response when this was
		// written (256 with v0.7.0's fixed 256 KiB windows). The server's
		// budget is 1 MiB and its stream grows to 256 KiB: 164 for the upload
		// (64 with v0.7.0's 1 MiB stream window). One per DATA frame on each
		// window made over 2000 each way. The bounds leave room for timing.
		log.infof(
			"TCP through the proxy: %d WINDOW_UPDATEs toward the server, %d toward the client",
			counted.frames.up.updates, counted.frames.down.updates,
		)
		testing.expectf(t, counted.frames.up.updates <= 64, "%d WINDOW_UPDATEs for the response", counted.frames.up.updates)
		testing.expectf(t, counted.frames.down.updates <= 330, "%d WINDOW_UPDATEs for the upload", counted.frames.down.updates)
		// The response to /big, then the answer to /sink: its length in digits.
		answer := len(fmt.tprint(H2F_BIG))
		testing.expect_value(t, down.bytes, H2F_BIG + answer)
		testing.expect_value(t, down.largest, 16384)
		testing.expect_value(t, down.frames, H2F_BIG / 16384 + 1)
		testing.expect_value(t, up.bytes, H2F_BIG)
		testing.expect_value(t, up.largest, 16384)
		testing.expectf(t, up.frames == H2F_BIG / 16384 || up.frames == H2F_BIG / 16384 + 1, "upload: %d DATA frames", up.frames)
		free(counted.frames, runtime.heap_allocator())
	}
	// Over TLS the proxy counts records instead: each carries at most 16384
	// bytes of plaintext, and each write the Stream submits ends one. The
	// driver writes the queued frames together and the Stream packs them into
	// whole records, up to a batch of them a write, so a frame's header rides
	// in the record of the payload before it: about one full record per
	// 16 KiB (see H2F_RECORDS).
	// That needs frames queued behind the one being written, which the
	// receiver's batched WINDOW_UPDATEs and the facades' one frame of
	// lookahead give.
	// Each direction is counted alone, so the receiver's WINDOW_UPDATEs, which
	// go the other way, are not in the count.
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

// 1000 sequential GETs of a 1 KiB answer over one unified client, over TCP
// (prior knowledge) and TLS: every answer arrives whole, and the time is
// logged, to show that writing frames together costs a small exchange nothing.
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

// --- the server facade's writes ---

H2F_BURST :: 64

// A client that sends 64 requests at once gets their responses in a few
// writes: the server queues every response the input asked for before it
// writes, and its output queue grows to hold them. It wrote each pass's few
// frames on their own before, one write for about every three responses.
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
