package async_e2e

import "core:log"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"

cd_h1_get :: proc(conn: net.TCP_Socket, path: string, wait: time.Duration) -> (head: string, closed: bool, took: time.Duration) {
	request := strings.concatenate({"GET ", path, " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"}, context.temp_allocator)
	began := time.tick_now()
	if _, error := net.send_tcp(conn, transmute([]u8)request); error != nil {
		return
	}
	_ = net.set_option(conn, .Receive_Timeout, wait)
	input := make([]u8, 8192, context.temp_allocator)
	have := 0
	for {
		end := strings.index(string(input[:have]), "\r\n\r\n")
		if end >= 0 {
			head = string(input[:end])
			length := 0
			for line in strings.split_lines(head, context.temp_allocator) {
				if strings.has_prefix(strings.to_lower(line, context.temp_allocator), "content-length:") {
					length, _ = strconv.parse_int(strings.trim_space(line[len("content-length:"):]))
				}
			}
			if have >= end + 4 + length {
				break
			}
		}
		n, error := net.recv_tcp(conn, input[have:])
		if error != nil || n <= 0 {
			return
		}
		have += n
	}
	took = time.tick_since(began)
	probe: [16]u8
	n, error := net.recv_tcp(conn, probe[:])
	closed = error == nil && n == 0

	return
}

@(test)
server_h1_max_connection_duration :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	us_runtime(&r)
	app: US_App
	duration := 400 * time.Millisecond
	if !us_start(t, &app, &r, {protocols = {.HTTP1}, max_connection_duration = duration}) {
		us_stop(t, &app)
		us_end(t, &app)
		return
	}
	began := time.tick_now()
	idle, dial_error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(dial_error == nil)
	sent := time.tick_since(began)
	head, closed, took := cd_h1_get(idle, "/hello", 10 * time.Second)
	answered := sent + took
	testing.expectf(t, strings.has_prefix(head, "HTTP/1.1 200"), "the first answer: %q", head)
	if answered < duration {
		testing.expectf(t, !strings.contains(strings.to_lower(head, context.temp_allocator), "connection: close"), "an answer %v after the dial, before the bound, keeps the connection: %q", answered, head)
	} else {
		log.infof("the first answer came %v after the dial, past the bound: its Connection field is not checked", answered)
	}
	if !closed {
		probe: [16]u8
		_ = net.set_option(idle, .Receive_Timeout, 10 * time.Second)
		n, error := net.recv_tcp(idle, probe[:])
		testing.expectf(t, error == nil && n == 0, "the idle connection was closed: %d %v", n, error)
	}
	closed_after := time.tick_since(began)
	testing.expectf(t, closed_after >= duration, "closed no sooner than the bound: %v", closed_after)
	e2e_close_tcp(idle)

	busy, busy_error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(busy_error == nil)
	polled, busy_closed, busy_took := cd_h1_get(busy, "/poll", 10 * time.Second)
	testing.expectf(t, strings.has_prefix(polled, "HTTP/1.1 200") && busy_took >= US_POLL - 50 * time.Millisecond, "the long poll finished past the bound: %q after %v", polled, busy_took)
	testing.expectf(t, strings.contains(strings.to_lower(polled, context.temp_allocator), "connection: close"), "its answer carries Connection: close: %q", polled)
	testing.expect(t, busy_closed, "the connection closed after it")
	e2e_close_tcp(busy)
	us_stop(t, &app)
	us_end(t, &app)
}

CD_H2_DURATION :: 2 * time.Second

@(test)
server_h2_max_connection_duration :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	app.slow_pause = CD_H2_DURATION + CD_H2_DURATION / 2
	h2e_app_start(&app, &r, {max_connection_duration = CD_H2_DURATION})
	configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = app.port}, protocols = {.HTTP2}}}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/slow", timeout = 30 * time.Second},
		{client = 0, method = .GET, path = "/hello", timeout = 30 * time.Second, after = 1},
	}
	run := UC_Runner {
		port      = app.port,
		configs   = configs[:],
		jobs      = jobs[:],
		cleartext = true,
	}
	uc_run(t, &run, &r)
	testing.expectf(t, jobs[0].error == nil && string(jobs[0].received[:]) == "slow\n", "the open request finished after the GOAWAY: %v %q", jobs[0].error, string(jobs[0].received[:]))
	testing.expectf(t, jobs[1].error == nil && string(jobs[1].received[:]) == "hello\n", "the later request: %v %q", jobs[1].error, string(jobs[1].received[:]))
	uc_free(&run)
	sync.lock(&app.mu)
	conns := app.conn_count
	sync.unlock(&app.mu)
	testing.expect_value(t, conns, 2)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

CD_H3_DURATION :: 4 * time.Second

@(test)
server_h3_max_connection_duration :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	app := new(H3E_App)
	defer free(app)
	app.slow_pause = CD_H3_DURATION + CD_H3_DURATION / 2
	if !h3e_start(t, app, &r, {max_connection_duration = CD_H3_DURATION}) {
		h3e_stop(t, app)
		return
	}
	roots := new(async.Cert_Pool)
	defer free(roots)
	if added, roots_error := async.cert_pool_parse(roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	defer free(pool)
	assert(async.h3_pool_init(pool, {}) == nil)
	configs := [?]async.Client_Config{{dial = uc_dial(app.port, roots), protocols = {.HTTP3}, h3_pool = pool}}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/slow", timeout = 30 * time.Second},
		{client = 0, method = .GET, path = "/hello", timeout = 30 * time.Second, after = 1},
	}
	run := UC_Runner {
		port    = app.port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	testing.expectf(t, jobs[0].error == nil && string(jobs[0].received[:]) == "slow\n", "the open request finished after the GOAWAY: %v %q (%v)", jobs[0].error, string(jobs[0].received[:]), jobs[0].failure)
	testing.expectf(t, jobs[1].error == nil && string(jobs[1].received[:]) == "hello\n", "the later request: %v %q (%v)", jobs[1].error, string(jobs[1].received[:]), jobs[1].failure)
	uc_free(&run)
	h3e_pool_destroy(t, pool)
	async.cert_pool_destroy(roots)
	h3e_stop(t, app)
	testing.expect_value(t, app.requests, 2)
	testing.expectf(t, app.peer_ports[0] != 0 && app.peer_ports[0] != app.peer_ports[1], "a new connection for the later request: ports %v", app.peer_ports[:2])
}

@(test)
client_max_connection_duration :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	{
		r: async.Runtime
		us_runtime(&r)
		peer := new(UR_H1_Peer)
		defer free(peer)
		port := ur_h1_start(peer, 0)
		configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = port}, protocols = {.HTTP1}, max_connection_duration = 200 * time.Millisecond}}
		jobs := [?]UC_Job {
			{client = 0, method = .GET, path = "/first", timeout = 30 * time.Second},
			{client = 0, method = .GET, path = "/second", timeout = 30 * time.Second, delay = 500 * time.Millisecond},
		}
		run := UC_Runner {
			port      = port,
			configs   = configs[:],
			jobs      = jobs[:],
			cleartext = true,
		}
		uc_run(t, &run, &r)
		for &j in jobs {
			testing.expectf(t, j.error == nil && j.status == 200, "HTTP/1.1 %s: %v %d", j.path, j.error, j.status)
		}
		uc_free(&run)
		ur_h1_stop(peer, port)
		end_runtime(t, &r)
		connections := sync.atomic_load(&peer.connections)
		testing.expectf(t, connections >= 2, "HTTP/1.1: %d connections for two requests that are further apart than one may last", connections)
	}
	{
		r: async.Runtime
		h2e_runtime(&r)
		app: H2E_App
		h2e_app_start(&app, &r, {})
		configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = app.port}, protocols = {.HTTP2}, max_connection_duration = 200 * time.Millisecond}}
		jobs := [?]UC_Job {
			{client = 0, method = .GET, path = "/hello", timeout = 30 * time.Second},
			{client = 0, method = .GET, path = "/hello", timeout = 30 * time.Second, delay = 500 * time.Millisecond},
		}
		run := UC_Runner {
			port      = app.port,
			configs   = configs[:],
			jobs      = jobs[:],
			cleartext = true,
		}
		uc_run(t, &run, &r)
		for &j in jobs {
			testing.expectf(t, j.error == nil && string(j.received[:]) == "hello\n", "HTTP/2: %v %q", j.error, string(j.received[:]))
		}
		uc_free(&run)
		sync.lock(&app.mu)
		conns := app.conn_count
		sync.unlock(&app.mu)
		testing.expectf(t, conns >= 2, "HTTP/2: %d connections for two requests that are further apart than one may last", conns)
		h2e_app_stop(t, &app)
		end_runtime(t, &r)
	}
}
