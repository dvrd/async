package async_e2e

import "base:runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"
import "shared:async/budget"
import "shared:async/tls"

H2S_ROOM :: 40 * 1024

h2s_frame :: proc(kind, flags: u8, stream: u32, payload: []u8) -> []u8 {
	frame := make([dynamic]u8, context.temp_allocator)
	n := len(payload)
	append(&frame, u8(n >> 16), u8(n >> 8), u8(n), kind, flags)
	append(&frame, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream))
	append(&frame, ..payload)
	return frame[:]
}

H2S_ALPN := [1]string{"h2"}

H2S_Client :: struct {
	conn:     ^tls.Conn,
	input:    [dynamic]u8,
	headers:  bool,
	body:     int,
	ended:    bool,
	goaway:   bool,
	eof:      bool,
}

h2s_read_until :: proc(c: ^H2S_Client, until: proc(c: ^H2S_Client) -> bool, deadline: time.Tick) {
	buffer: [16384]u8
	for !until(c) && !c.eof && !c.goaway && time.tick_diff(time.tick_now(), deadline) > 0 {
		for len(c.input) >= 9 {
			size := int(c.input[0]) << 16 | int(c.input[1]) << 8 | int(c.input[2])
			if len(c.input) < 9 + size {
				break
			}
			kind, flags := c.input[3], c.input[4]
			stream := u32(c.input[5] & 0x7f) << 24 | u32(c.input[6]) << 16 | u32(c.input[7]) << 8 | u32(c.input[8])
			switch {
			case kind == 0x4 && flags & 0x1 == 0:
				_, _ = tls.write(c.conn, h2s_frame(0x4, 0x1, 0, nil))
			case kind == 0x1 && stream == 1:
				c.headers = true
				c.ended ||= flags & 0x1 != 0
			case kind == 0x0 && stream == 1:
				c.body += size
				c.ended ||= flags & 0x1 != 0
			case kind == 0x7:
				c.goaway = true
			}
			remove_range(&c.input, 0, 9 + size)
		}
		if until(c) {
			return
		}
		n, error := tls.read(c.conn, buffer[:])
		if n > 0 {
			append(&c.input, ..buffer[:n])
		} else if error != nil {
			c.eof = true
		}
	}
}

@(test)
h2_server_reads_a_window_update_under_a_full_scope :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	scope, created := budget.create_root({bytes = 4 << 20})
	assert(created == .None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	assert(bound == nil)
	defer budget.binding_release(&binding)
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	defer testing.expect(t, async.certificate_destroy(store) == nil)
	config := async.Accept_TLS_Config {
		certificates = {store},
		next_protos  = []string{async.ALPN_H2},
		stream       = {allocator = budget.allocator(binding)},
	}
	r: async.Runtime
	h2e_runtime(&r)
	gauge: async.Load_Gauge
	pool: async.TLS_Record_Pool
	pool_region := tls_pool_test_begin(&pool, &gauge, 2)
	defer free_pool_region(pool_region)
	app: H2E_App
	app.tls = &config
	app.records = &pool
	h2e_app_start(&app, &r, {idle_timeout = time.Minute, response_timeout = time.Minute})

	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator)
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(roots)
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, app.port})
	assert(dialed == nil)
	assert(net.set_option(socket, .Receive_Timeout, 5 * time.Second) == .None)
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = socket
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	client_config := tls.Config {
		server_name = SERVER_NAME,
		root_cas    = roots.roots[:roots.count],
		next_protos = H2S_ALPN[:],
	}
	assert(tls.client(conn, net.tcp_connection(transport), client_config, allocator) == nil)
	assert(tls.handshake_until(conn, time.time_add(time.now(), 5 * time.Second)) == nil)
	c := H2S_Client {
		conn  = conn,
		input = make([dynamic]u8, allocator),
	}
	defer delete(c.input)

	window_zero := [6]u8{0, 4, 0, 0, 0, 0}
	_, _ = tls.write(conn, transmute([]u8)string(H2I_PREFACE))
	_, _ = tls.write(conn, h2s_frame(0x4, 0, 0, window_zero[:]))
	_, _ = tls.write(conn, transmute([]u8)h2i_get(1, "/hello"))
	h2s_read_until(&c, proc(c: ^H2S_Client) -> bool {return c.headers}, time.tick_add(time.tick_now(), 10 * time.Second))
	testing.expect(t, c.headers && c.body == 0, "the head came, the body waits")
	time.sleep(200 * time.Millisecond)

	view, _ := budget.snapshot(scope)
	filler, filled := budget.reserve(scope, {bytes = view.limits.bytes - view.used.bytes - H2S_ROOM})
	testing.expect_value(t, filled, budget.Scope_Error.None)
	increment := [4]u8{0, 0, 0xff, 0xff}
	_, _ = tls.write(conn, h2s_frame(0x8, 0, 1, increment[:]))
	h2s_read_until(&c, proc(c: ^H2S_Client) -> bool {return c.ended}, time.tick_add(time.tick_now(), 10 * time.Second))
	testing.expect(t, c.ended && c.body > 0, "the body came once the window opened")
	testing.expect(t, !c.goaway && !c.eof, "the connection lives")
	budget.release(&filler)

	tls.conn_close(conn)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	async.tls_record_pool_destroy(&pool)
}

h2s_dial :: proc(t: ^testing.T, port: int, roots: ^tls.Cert_Pool, c: ^H2S_Client, transport: ^net.TCP_Connection) -> bool {
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, port})
	if dialed != nil {
		return false
	}
	_ = net.set_option(socket, .Receive_Timeout, 5 * time.Second)
	transport.socket = socket
	config := tls.Config {
		server_name = SERVER_NAME,
		root_cas    = roots.roots[:roots.count],
		next_protos = H2S_ALPN[:],
	}
	return tls.client(c.conn, net.tcp_connection(transport), config, runtime.heap_allocator()) == nil &&
		tls.handshake_until(c.conn, time.time_add(time.now(), 5 * time.Second)) == nil
}

@(test)
h2_server_serves_over_tls_with_its_ingress_taken_per_read :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	defer testing.expect(t, async.certificate_destroy(store) == nil)
	config := async.Accept_TLS_Config {
		certificates = {store},
		next_protos  = []string{async.ALPN_H2},
	}
	r: async.Runtime
	h2e_runtime(&r)
	gauge: async.Load_Gauge
	pool: async.TLS_Record_Pool
	pool_region := tls_pool_test_begin(&pool, &gauge, 2)
	defer free_pool_region(pool_region)
	app: H2E_App
	app.tls = &config
	app.records = &pool
	h2e_app_start(&app, &r, {idle_timeout = time.Minute, response_timeout = time.Minute})
	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator)
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(roots)
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	c := H2S_Client {
		conn  = conn,
		input = make([dynamic]u8, allocator),
	}
	defer delete(c.input)
	assert(h2s_dial(t, app.port, roots, &c, transport))

	_, _ = tls.write(conn, transmute([]u8)string(H2I_PREFACE + H2I_SETTINGS))
	head := transmute([]u8)h2b_post(1, "/echo")
	_, _ = tls.write(conn, head[:5])
	time.sleep(50 * time.Millisecond)
	_, _ = tls.write(conn, head[5:])
	body := make([]u8, 10 * 1000, allocator)
	defer delete(body, allocator)
	for &b, i in body {
		b = u8('a' + i % 26)
	}
	frames := make([dynamic]u8, allocator)
	defer delete(frames)
	for i in 0 ..< 10 {
		append(&frames, ..transmute([]u8)h2b_data(1, body[i * 1000:(i + 1) * 1000], i == 9))
	}
	for at := 0; at < len(frames); at += 2500 {
		_, _ = tls.write(conn, frames[at:min(at + 2500, len(frames))])
		time.sleep(10 * time.Millisecond)
	}
	h2s_read_until(&c, proc(c: ^H2S_Client) -> bool {return c.ended}, time.tick_add(time.tick_now(), 10 * time.Second))
	testing.expect(t, c.ended, "the echo ended")
	testing.expect_value(t, c.body, len(body))

	half := transmute([]u8)h2b_post(3, "/echo")
	_, _ = tls.write(conn, half[:6])
	time.sleep(50 * time.Millisecond)
	e2e_close_tcp(transport.socket)
	retired := sync.sema_wait_with_timeout(&app.retired, 10 * time.Second)
	testing.expect(t, retired, "the connection retired")
	if retired {
		sync.post(&app.retired)
	}
	sync.lock(&app.mu)
	first := app.conns[0]
	sync.unlock(&app.mu)
	testing.expect_value(t, first.records.held, 0)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	async.tls_record_pool_destroy(&pool)
}

H2S_FLIGHT_ROOM :: 48 * 1024

@(test)
h2_server_reads_under_a_full_scope_with_a_write_in_flight :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	scope, created := budget.create_root({bytes = 8 << 20})
	assert(created == .None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	assert(bound == nil)
	defer budget.binding_release(&binding)
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	defer testing.expect(t, async.certificate_destroy(store) == nil)
	config := async.Accept_TLS_Config {
		certificates = {store},
		next_protos  = []string{async.ALPN_H2},
		stream       = {allocator = budget.allocator(binding)},
	}
	r: async.Runtime
	h2e_runtime(&r)
	gauge: async.Load_Gauge
	pool: async.TLS_Record_Pool
	pool_region := tls_pool_test_begin(&pool, &gauge, 2)
	defer free_pool_region(pool_region)
	app: H2E_App
	app.tls = &config
	app.records = &pool
	app.send_buffer = 16 * 1024
	h2e_app_start(&app, &r, {idle_timeout = time.Minute, response_timeout = time.Minute, response_rate_grace = time.Minute})

	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator)
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(roots)
	raw := h2b_dial(app.port, 16 * 1024)
	defer free(raw, allocator)
	assert(net.set_option(raw.socket, .Receive_Timeout, 5 * time.Second) == .None)
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = raw.socket
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	client_config := tls.Config {
		server_name = SERVER_NAME,
		root_cas    = roots.roots[:roots.count],
		next_protos = H2S_ALPN[:],
	}
	assert(tls.client(conn, net.tcp_connection(transport), client_config, allocator) == nil)
	assert(tls.handshake_until(conn, time.time_add(time.now(), 5 * time.Second)) == nil)
	c := H2S_Client {
		conn  = conn,
		input = make([dynamic]u8, allocator),
	}
	defer delete(c.input)

	window := [6]u8{0, 4, 0x7f, 0xff, 0xff, 0xff}
	increment := [4]u8{0x3f, 0xff, 0, 0}
	_, _ = tls.write(conn, transmute([]u8)string(H2I_PREFACE))
	_, _ = tls.write(conn, h2s_frame(0x4, 0, 0, window[:]))
	_, _ = tls.write(conn, h2s_frame(0x8, 0, 0, increment[:]))
	_, _ = tls.write(conn, transmute([]u8)h2i_get(1, "/big"))
	time.sleep(500 * time.Millisecond)

	view, _ := budget.snapshot(scope)
	filler, filled := budget.reserve(scope, {bytes = view.limits.bytes - view.used.bytes - H2S_FLIGHT_ROOM})
	testing.expect_value(t, filled, budget.Scope_Error.None)
	_, _ = tls.write(conn, transmute([]u8)string(H2I_PING))
	time.sleep(100 * time.Millisecond)
	h2s_read_until(&c, proc(c: ^H2S_Client) -> bool {return c.ended}, time.tick_add(time.tick_now(), 30 * time.Second))
	testing.expect(t, c.ended, "the response ended")
	testing.expect_value(t, c.body, H2E_BIG)
	testing.expect(t, !c.goaway && !c.eof, "the connection lives")
	budget.release(&filler)

	tls.conn_close(conn)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	async.tls_record_pool_destroy(&pool)
}

@(test)
h2_server_takes_its_ingress_per_read_under_a_budget_allocator :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	scope, created := budget.create_root({bytes = 64 << 20})
	assert(created == .None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	assert(bound == nil)
	defer budget.binding_release(&binding)
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	defer testing.expect(t, async.certificate_destroy(store) == nil)
	config := async.Accept_TLS_Config {
		certificates = {store},
		next_protos  = []string{async.ALPN_H2},
	}
	r: async.Runtime
	h2e_runtime(&r)
	gauge: async.Load_Gauge
	pool: async.TLS_Record_Pool
	pool_region := tls_pool_test_begin(&pool, &gauge, 2)
	defer free_pool_region(pool_region)
	app: H2E_App
	app.tls = &config
	app.records = &pool
	h2e_app_start(&app, &r, {idle_timeout = time.Minute, allocator = budget.allocator(binding)})
	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator)
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(roots)
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	c := H2S_Client {
		conn  = conn,
		input = make([dynamic]u8, allocator),
	}
	defer delete(c.input)
	assert(h2s_dial(t, app.port, roots, &c, transport))
	_, _ = tls.write(conn, transmute([]u8)string(H2I_PREFACE + H2I_SETTINGS))
	_, _ = tls.write(conn, transmute([]u8)h2i_get(1, "/hello"))
	h2s_read_until(&c, proc(c: ^H2S_Client) -> bool {return c.ended}, time.tick_add(time.tick_now(), 10 * time.Second))
	testing.expect(t, c.ended, "served")
	time.sleep(100 * time.Millisecond)
	server := h2e_first_server(&app, 5 * time.Second)
	if testing.expect(t, server != nil, "the connection serves") {
		testing.expect(t, server._driver.ingress_lazy, "the ingress is taken per read")
		testing.expect(t, server._driver.ingress == nil, "an idle connection holds none")
	}
	tls.conn_close(conn)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	async.tls_record_pool_destroy(&pool)
}
