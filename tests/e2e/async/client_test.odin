package async_e2e

// The unified client (src/client.odin) against the unified server
// (server_test.odin's site): the protocol each configuration picks, the
// fallback from HTTP/3 to TCP when nothing was sent, and one task that keeps
// HTTP/1.1, HTTP/2 and HTTP/3 exchanges waiting at once.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"

UC_MAX_CLIENTS :: 4

UC_Job :: struct {
	client:   int,
	method:   async.Http_Method,
	path:     string,
	body:     []u8,
	// The exchange's deadline; zero is 15 seconds.
	timeout:  time.Duration,
	// Progress.
	request:  async.Http_Request,
	url:      [128]u8,
	x:        async.Client_Exchange,
	begun:    bool,
	finished: bool,
	head:     bool,
	sent:     int,
	done:     bool,
	// Results.
	status:   int,
	protocol: async.Protocol,
	bound:    bool,
	received: [dynamic]u8,
	error:    async.Error,
	failure:  async.Client_Failure,
}

// One task that runs every job on its clients and closes them after.
UC_Runner :: struct {
	r:           ^async.Runtime,
	task:        async.Task,
	port:        int,
	configs:     []async.Client_Config,
	clients:     [UC_MAX_CLIENTS]async.Client,
	jobs:        []UC_Job,
	begun:       bool,
	begin_error: async.Error,
	closing:     bool,
	resumes:     int,
	// Per client: resumes in which it asked to run again.
	yields:      [UC_MAX_CLIENTS]int,
	done:        sync.Sema,
}

uc_dial :: proc(port: int, roots: ^async.Root_Pool) -> async.Dial_Config {
	return {host = "127.0.0.1", port = port, tls = async.Dial_TLS{server_name = "synthetic.invalid", roots = roots}}
}

uc_run :: proc(t: ^testing.T, run: ^UC_Runner, r: ^async.Runtime) -> bool {
	run.r = r
	for &j in run.jobs {
		j.received = make([dynamic]u8, runtime.heap_allocator())
	}
	run.task = {
		data      = run,
		resume    = uc_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			run := cast(^UC_Runner)data
			done := true
			for i in 0 ..< len(run.configs) {
				if async.client_cancel(&run.clients[i]) != .Done {
					done = false
				}
			}
			return .Done if done else .Yield
		},
		on_done   = proc(data: rawptr) {
			run := cast(^UC_Runner)data
			// Exchanges still held (a cancelled run) are detached first.
			for i in 0 ..< len(run.configs) {
				async.client_destroy(&run.clients[i])
			}
			for &j in run.jobs {
				async.client_exchange_destroy(&j.x)
			}
			sync.post(&run.done)
		},
	}
	assert(async.spawn(r, &run.task).kind == .None)
	finished := sync.sema_wait_with_timeout(&run.done, 40 * time.Second)
	testing.expect(t, finished, "the client task finished")
	if !finished {
		_ = async.cancel(r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	}

	return testing.expectf(t, run.begin_error.kind == .None, "client_begin: %v", run.begin_error)
}

uc_free :: proc(run: ^UC_Runner) {
	for &j in run.jobs {
		delete(j.received)
	}
}

uc_resume :: proc(data: rawptr) -> async.Resume_Result {
	run := cast(^UC_Runner)data
	run.resumes += 1
	if !run.begun {
		run.begun = true
		for config, i in run.configs {
			if error := async.client_begin(&run.clients[i], &run.task, config); error.kind != .None {
				run.begin_error = error
				return .Done
			}
		}
	}
	all := true
	for &j in run.jobs {
		if !j.done {
			uc_step(run, &j)
		}
		all = all && j.done
	}
	if all && !run.closing {
		run.closing = true
		for i in 0 ..< len(run.configs) {
			_ = async.client_close(&run.clients[i], async.deadline_after(run.r, 2 * time.Second))
		}
	}
	result := async.Resume_Result.Waiting
	finished := true
	for i in 0 ..< len(run.configs) {
		step := async.client_resume(&run.clients[i])
		if step == .Yield {
			run.yields[i] += 1
			result = .Yield
		}
		if step != .Done {
			finished = false
		}
	}
	if run.closing && finished {
		return .Done
	}

	return result
}

uc_step :: proc(run: ^UC_Runner, j: ^UC_Job) {
	c := &run.clients[j.client]
	if !j.begun {
		j.request = {
			method = j.method,
			url    = fmt.bprintf(j.url[:], "https://synthetic.invalid:%d%s", run.port, j.path),
		}
		length := i64(len(j.body)) if j.method == .POST else -1
		timeout := j.timeout if j.timeout > 0 else 15 * time.Second
		if error := async.client_request_begin(c, &j.x, &j.request, length, async.deadline_after(run.r, timeout)); error.kind != .None {
			j.error = error
			j.done = true
			return
		}
		j.begun = true
	}
	for j.sent < len(j.body) {
		n, error := async.client_request_write(&j.x, j.body[j.sent:])
		if error.kind == .Pending {
			return
		}
		if error.kind != .None {
			uc_end(j, error)
			return
		}
		j.sent += n
	}
	if !j.finished {
		error := async.client_request_finish(&j.x)
		if error.kind == .Pending {
			return
		}
		if error.kind != .None {
			uc_end(j, error)
			return
		}
		j.finished = true
	}
	if !j.head {
		head, error := async.client_response_head(&j.x)
		if error.kind == .Pending {
			return
		}
		if error.kind != .None {
			uc_end(j, error)
			return
		}
		j.head = true
		j.status = head.status
	}
	buffer: [4096]u8
	for {
		n, error := async.client_response_read(&j.x, buffer[:])
		#partial switch error.kind {
		case .None:
			append(&j.received, ..buffer[:n])
			continue
		case .Pending:
			return
		case .Peer_Closed:
			uc_end(j, {})
		case:
			uc_end(j, error)
		}
		return
	}
}

uc_end :: proc(j: ^UC_Job, error: async.Error) {
	j.error = error
	j.protocol, j.bound = async.client_exchange_protocol(&j.x)
	j.failure = async.client_exchange_failure(&j.x)
	async.client_exchange_destroy(&j.x)
	j.done = true
}

uc_payload :: proc(size: int) -> []u8 {
	data := make([]u8, size, context.temp_allocator)
	for &c, i in data {
		c = u8('A' + (i * 11) % 26)
	}
	return data
}

// A TLS server speaking all three protocols at one port, and an HTTP/3 pool
// with the test roots.
UC_Site :: struct {
	app:   US_App,
	pool:  async.H3_Pool,
	roots: async.Root_Pool,
}

uc_site_start :: proc(t: ^testing.T, site: ^UC_Site, r: ^async.Runtime, protocols: bit_set[async.Protocol]) -> bool {
	us_runtime(r)
	assert(async.root_pool_parse(&site.roots, H3E_CERT) == nil)
	assert(async.h3_pool_init(&site.pool, {}).kind == .None)
	port := us_shared_port()
	quic := port if .H3 in protocols else 0
	config := async.Server_Config {
		endpoint  = {net.IP4_Loopback, port},
		tls       = us_tls(&site.app),
		protocols = protocols,
		quic_port = quic,
	}

	return us_start(t, &site.app, r, config)
}

uc_site_stop :: proc(t: ^testing.T, site: ^UC_Site) {
	us_stop(t, &site.app)
	async.h3_pool_close(&site.pool)
	us_end(t, &site.app)
	async.root_pool_destroy(&site.roots)
}

// Default protocols over TLS take HTTP/2 by ALPN; {.HTTP1} takes HTTP/1.1;
// .H3 goes to the pool first. A GET and a pushed POST body each way.
@(test)
client_picks_the_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .H2, .H3}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial},
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.H3}, h3_pool = &site.pool},
		{dial = dial, protocols = {.HTTP1, .H2, .H3}, h3_pool = &site.pool},
	}
	expected := [?]async.Protocol{.H2, .HTTP1, .H3, .H3}
	body := uc_payload(US_ECHO_BYTES)
	jobs: [len(configs) * 2]UC_Job
	for i in 0 ..< len(configs) {
		jobs[2 * i] = {client = i, method = .GET, path = "/hello"}
		jobs[2 * i + 1] = {client = i, method = .POST, path = "/echo", body = body}
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	for &j in jobs {
		want := expected[j.client]
		testing.expectf(t, j.error.kind == .None, "client %d %s: %v %v", j.client, j.path, j.error, j.failure)
		testing.expectf(t, j.bound && j.protocol == want, "client %d %s ran on %v (want %v)", j.client, j.path, j.protocol, want)
		testing.expectf(t, j.status == 200, "client %d %s: status %d", j.client, j.path, j.status)
		if j.method == .GET {
			text := fmt.tprintf("%s GET /hello", us_protocol_name(want))
			testing.expectf(t, string(j.received[:]) == text, "client %d: %q", j.client, string(j.received[:]))
		} else {
			testing.expectf(t, string(j.received[:]) == string(body), "client %d: echoed %d bytes", j.client, len(j.received))
		}
	}
	uc_free(&run)
	uc_site_stop(t, site)
}

// No HTTP/3 listener at the port: a GET falls back to TCP (and takes HTTP/2
// there); a POST with a body does not, and fails with HTTP/3's error.
@(test)
client_falls_back_from_http3_to_tcp :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .H2}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	configs := [?]async.Client_Config{{dial = uc_dial(port, &site.roots), protocols = {.HTTP1, .H2, .H3}, h3_pool = &site.pool}}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/hello", timeout = 6 * time.Second},
		{client = 0, method = .POST, path = "/echo", body = uc_payload(64), timeout = 6 * time.Second},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	get := &jobs[0]
	testing.expectf(t, get.error.kind == .None && get.status == 200, "the GET fell back: %v %d", get.error, get.status)
	testing.expectf(t, get.bound && get.protocol == .H2, "over TCP, by ALPN HTTP/2: %v", get.protocol)
	testing.expectf(t, string(get.received[:]) == "H2 GET /hello", "answered: %q", string(get.received[:]))
	testing.expectf(t, get.failure.h3.client != .None, "HTTP/3's failure is kept: %v", get.failure.h3)
	post := &jobs[1]
	testing.expectf(t, post.error.kind != .None, "the POST did not fall back: %v", post.error)
	testing.expectf(t, post.protocol == .H3, "it failed on HTTP/3: %v", post.protocol)
	testing.expect_value(t, us_count(&site.app.requests, .H2), 1)
	uc_free(&run)
	uc_site_stop(t, site)
}

// One task keeps several waits armed at once: two HTTP/1.1 connections, an
// HTTP/2 connection and an HTTP/3 lane, each waiting on a response that
// another thread delays. Every exchange completes on its protocol, and the
// HTTP/1.1 and HTTP/3 clients are resumed by those events, not in a loop.
@(test)
client_keeps_several_waits_on_one_task :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .H2, .H3}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}, max_connections = 2},
		{dial = dial, protocols = {.H2}},
		{dial = dial, protocols = {.H3}, h3_pool = &site.pool},
	}
	expected := [?]async.Protocol{.HTTP1, .H2, .H3}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/slow?1"},
		{client = 0, method = .GET, path = "/slow?2"},
		{client = 1, method = .GET, path = "/slow?3"},
		{client = 1, method = .GET, path = "/slow?4"},
		{client = 2, method = .GET, path = "/slow?5"},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	start := time.tick_now()
	uc_run(t, &run, &r)
	elapsed := time.tick_since(start)
	for &j in jobs {
		want := expected[j.client]
		testing.expectf(t, j.error.kind == .None && j.status == 200, "%s: %v %d", j.path, j.error, j.status)
		testing.expectf(t, j.protocol == want, "%s ran on %v (want %v)", j.path, j.protocol, want)
		text := fmt.tprintf("slow %s", us_protocol_name(want))
		testing.expectf(t, string(j.received[:]) == text, "%s: %q", j.path, string(j.received[:]))
	}
	// A client that spun on its waits would ask to run again thousands of
	// times in the slow responses' 100 ms; one driven by its Streams' and its
	// lane's events stays far below this. The HTTP/2 client is not held to it:
	// its driver counts every open stream as engine work on each pass
	// (h2_driver_engine), so it yields until its streams close.
	testing.expectf(t, run.yields[0] < 300, "the HTTP/1.1 client yielded %d times", run.yields[0])
	testing.expectf(t, run.yields[2] < 300, "the HTTP/3 client yielded %d times", run.yields[2])
	log.infof("resumed %d times in %v; yields per client %v", run.resumes, elapsed, run.yields)
	testing.expect_value(t, us_count(&site.app.requests, .HTTP1), 2)
	testing.expect_value(t, us_count(&site.app.requests, .H2), 2)
	testing.expect_value(t, us_count(&site.app.requests, .H3), 1)
	uc_free(&run)
	uc_site_stop(t, site)
}
