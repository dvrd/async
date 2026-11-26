package async_e2e

// The unified client (src/client.odin) against the unified server
// (server_test.odin's site): the protocol each configuration picks, the
// fallback from HTTP/3 to TCP when nothing was sent, and one task that keeps
// HTTP/1.1, HTTP/2 and HTTP/3 exchanges waiting at once.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:mem"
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
	// Above zero: the job begins only once job after - 1 is done, and
	// UC_Runner.gap after that.
	after:    int,
	ready_at: async.Deadline,
	// Progress.
	request:  async.Http_Request,
	url:      [128]u8,
	x:        async.Client_Exchange,
	begun:    bool,
	finished: bool,
	head:     bool,
	sent:     int,
	done:     bool,
	began:    time.Tick,
	ended:    time.Tick,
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
	// Requests go to http://127.0.0.1 instead of https://synthetic.invalid.
	cleartext:   bool,
	// See UC_Job.after.
	gap:         time.Duration,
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
		if !j.done && j.after > 0 && !j.begun {
			if !run.jobs[j.after - 1].done {
				all = false
				continue
			}
			if j.ready_at == {} {
				j.ready_at = async.deadline_after(run.r, run.gap)
			}
			if async.sleep_until_earlier(run.r, j.ready_at).kind == .Pending {
				all = false
				continue
			}
		}
		if !j.done {
			uc_step(run, &j)
		}
		all = all && j.done
	}
	if all && !run.closing {
		run.closing = true
		for i in 0 ..< len(run.configs) {
			_ = async.client_shutdown(&run.clients[i], async.deadline_after(run.r, 2 * time.Second))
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
		base := "http://127.0.0.1" if run.cleartext else "https://synthetic.invalid"
		j.request = {
			method = j.method,
			url    = fmt.bprintf(j.url[:], "%s:%d%s", base, run.port, j.path),
		}
		length := i64(len(j.body)) if j.method == .POST else -1
		timeout := j.timeout if j.timeout > 0 else 15 * time.Second
		if error := async.client_exchange_begin(c, &j.x, &j.request, length, async.deadline_after(run.r, timeout)); error.kind != .None {
			j.error = error
			j.done = true
			return
		}
		j.begun = true
		j.began = time.tick_now()
	}
	for j.sent < len(j.body) {
		n, error := async.client_exchange_write(&j.x, j.body[j.sent:])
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
		error := async.client_exchange_finish(&j.x)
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
		head, error := async.client_exchange_head(&j.x)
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
		n, error := async.client_exchange_read(&j.x, buffer[:])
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
	j.ended = time.tick_now()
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
	config := async.Server_Config {
		tls       = us_tls(&site.app),
		protocols = protocols,
	}

	return us_start_shared(t, &site.app, r, config)
}

uc_site_stop :: proc(t: ^testing.T, site: ^UC_Site) {
	us_stop(t, &site.app)
	async.h3_pool_destroy(&site.pool)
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
	// lane's events stays far below this.
	testing.expectf(t, run.yields[0] < 300, "the HTTP/1.1 client yielded %d times", run.yields[0])
	testing.expectf(t, run.yields[1] < 300, "the HTTP/2 client yielded %d times", run.yields[1])
	testing.expectf(t, run.yields[2] < 300, "the HTTP/3 client yielded %d times", run.yields[2])
	log.infof("resumed %d times in %v; yields per client %v", run.resumes, elapsed, run.yields)
	testing.expect_value(t, us_count(&site.app.requests, .HTTP1), 2)
	testing.expect_value(t, us_count(&site.app.requests, .H2), 2)
	testing.expect_value(t, us_count(&site.app.requests, .H3), 1)
	uc_free(&run)
	uc_site_stop(t, site)
}

// One exchange per client on one task, for the tests of cancel and of a
// client destroyed under its exchanges.
UC_Probe :: struct {
	r:           ^async.Runtime,
	task:        async.Task,
	port:        int,
	path:        string,
	configs:     []async.Client_Config,
	clients:     [UC_MAX_CLIENTS]async.Client,
	requests:    [UC_MAX_CLIENTS]async.Http_Request,
	urls:        [UC_MAX_CLIENTS][128]u8,
	xs:          [UC_MAX_CLIENTS]async.Client_Exchange,
	begun:       bool,
	begin_error: async.Error,
	// Cancel: what the exchange's calls returned right after
	// client_exchange_cancel (head, read, write).
	cancel:      bool,
	waiting:     [UC_MAX_CLIENTS]bool,
	cancelled:   [UC_MAX_CLIENTS][3]async.Error_Kind,
	// Destroy: the head each exchange got, and a copy of its first field.
	heads:       [UC_MAX_CLIENTS]async.Client_Response,
	field:       [UC_MAX_CLIENTS][64]u8,
	field_len:   [UC_MAX_CLIENTS]int,
	have:        [UC_MAX_CLIENTS]bool,
	ready:       bool,
	heads_in:    sync.Sema,
	// After client_destroy, before client_exchange_destroy: the head's
	// field strings still in live memory, and equal to the copy.
	track:       ^mem.Tracking_Allocator,
	live:        [UC_MAX_CLIENTS]bool,
	same:        [UC_MAX_CLIENTS]bool,
	ended:       [UC_MAX_CLIENTS]bool,
	closing:     bool,
	done:        sync.Sema,
}

uc_probe_spawn :: proc(run: ^UC_Probe, r: ^async.Runtime) {
	run.r = r
	run.task = {
		data      = run,
		resume    = uc_probe_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			run := cast(^UC_Probe)data
			done := true
			for i in 0 ..< len(run.configs) {
				if async.client_cancel(&run.clients[i]) != .Done {
					done = false
				}
			}
			return .Done if done else .Yield
		},
		on_done   = proc(data: rawptr) {
			run := cast(^UC_Probe)data
			for i in 0 ..< len(run.configs) {
				async.client_destroy(&run.clients[i])
			}
			for i in 0 ..< len(run.configs) {
				if run.have[i] {
					run.live[i], run.same[i] = uc_probe_head_alive(run, i)
				}
				async.client_exchange_destroy(&run.xs[i])
			}
			sync.post(&run.done)
		},
	}
	assert(async.spawn(r, &run.task).kind == .None)
}

// Whether the head's first field still lies in memory the tracker holds, and
// still reads as it did when the head arrived.
uc_probe_head_alive :: proc(run: ^UC_Probe, i: int) -> (live: bool, same: bool) {
	headers := run.heads[i].headers
	if len(headers) == 0 || run.track == nil {
		return false, false
	}
	name := uintptr(raw_data(headers[0].name))
	track := run.track
	sync.mutex_lock(&track.mutex)
	for pointer, entry in track.allocation_map {
		start := uintptr(pointer)
		if name >= start && name + uintptr(len(headers[0].name)) <= start + uintptr(entry.size) {
			live = true
			break
		}
	}
	sync.mutex_unlock(&track.mutex)
	if live {
		text := fmt.tprintf("%s: %s", headers[0].name, headers[0].value)
		same = text == string(run.field[i][:run.field_len[i]])
	}

	return live, same
}

uc_probe_resume :: proc(data: rawptr) -> async.Resume_Result {
	run := cast(^UC_Probe)data
	if !run.begun {
		run.begun = true
		for config, i in run.configs {
			if error := async.client_begin(&run.clients[i], &run.task, config); error.kind != .None {
				run.begin_error = error
				return .Done
			}
			run.requests[i] = {
				method = .GET,
				url    = fmt.bprintf(run.urls[i][:], "https://synthetic.invalid:%d%s", run.port, run.path),
			}
			deadline := async.deadline_after(run.r, 15 * time.Second)
			if error := async.client_exchange_begin(&run.clients[i], &run.xs[i], &run.requests[i], -1, deadline); error.kind != .None {
				run.begin_error = error
				return .Done
			}
		}
	}
	all := true
	for i in 0 ..< len(run.configs) {
		if run.ended[i] {
			continue
		}
		x := &run.xs[i]
		if !run.waiting[i] && !run.have[i] {
			if _, bound := async.client_exchange_protocol(x); !bound {
				all = false
				continue
			}
			if async.client_exchange_finish(x).kind == .Pending {
				all = false
				continue
			}
			head, error := async.client_exchange_head(x)
			if run.cancel {
				if error.kind == .Pending {
					run.waiting[i] = true
				}
			} else if error.kind == .None {
				run.heads[i] = head
				run.have[i] = true
				if len(head.headers) > 0 {
					text := fmt.bprintf(run.field[i][:], "%s: %s", head.headers[0].name, head.headers[0].value)
					run.field_len[i] = len(text)
				}
			}
		}
		if run.cancel && run.waiting[i] {
			async.client_exchange_cancel(x)
			buffer: [16]u8
			_, head := async.client_exchange_head(x)
			_, read := async.client_exchange_read(x, buffer[:])
			_, write := async.client_exchange_write(x, buffer[:])
			run.cancelled[i] = {head.kind, read.kind, write.kind}
			async.client_exchange_destroy(x)
			run.ended[i] = true
			continue
		}
		all = false
	}
	if !run.cancel && !run.ready {
		ready := true
		for i in 0 ..< len(run.configs) {
			ready = ready && run.have[i]
		}
		if ready {
			// The test thread cancels the task now: the exchanges stay.
			run.ready = true
			sync.post(&run.heads_in)
		}
	}
	if run.cancel && all && !run.closing {
		run.closing = true
		for i in 0 ..< len(run.configs) {
			_ = async.client_shutdown(&run.clients[i], async.deadline_after(run.r, 2 * time.Second))
		}
	}
	result := async.Resume_Result.Waiting
	finished := true
	for i in 0 ..< len(run.configs) {
		step := async.client_resume(&run.clients[i])
		if step == .Yield {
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

// client_exchange_cancel on an exchange waiting for its response head: every
// later call returns .Cancelled at once, on each protocol, HTTP/1.1 included
// (it used to keep returning .Pending with no wait armed).
@(test)
client_cancel_fails_later_calls_on_each_protocol :: proc(t: ^testing.T) {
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
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.H2}},
		{dial = dial, protocols = {.H3}, h3_pool = &site.pool},
	}
	run := new(UC_Probe, runtime.heap_allocator())
	defer free(run, runtime.heap_allocator())
	run.port, run.path, run.configs, run.cancel = port, "/hold", configs[:], true
	uc_probe_spawn(run, &r)
	finished := sync.sema_wait_with_timeout(&run.done, 30 * time.Second)
	testing.expect(t, finished, "the client task finished")
	if !finished {
		_ = async.cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	}
	testing.expectf(t, run.begin_error.kind == .None, "begin: %v", run.begin_error)
	for config, i in configs {
		want := [3]async.Error_Kind{.Cancelled, .Cancelled, .Cancelled}
		testing.expectf(t, run.cancelled[i] == want, "%v: head, read, write after cancel: %v", config.protocols, run.cancelled[i])
	}
	uc_site_stop(t, site)
}

// A client destroyed (from on_done, after client_cancel) under exchanges that
// hold a response head: the head's fields stay readable until
// client_exchange_destroy, on each protocol, and client_exchange_destroy
// frees them. Every allocation goes through one tracking allocator.
@(test)
client_destroy_keeps_heads_until_the_exchange_is_destroyed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .H2, .H3}) {
		uc_site_stop(t, site)
		return
	}
	pool := new(async.H3_Pool, runtime.heap_allocator())
	defer free(pool, runtime.heap_allocator())
	assert(async.h3_pool_init(pool, {allocator = allocator}).kind == .None)
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}, http1 = {allocator = allocator}, allocator = allocator},
		{dial = dial, protocols = {.H2}, allocator = allocator},
		{dial = dial, protocols = {.H3}, h3_pool = pool, allocator = allocator},
	}
	run := new(UC_Probe, runtime.heap_allocator())
	defer free(run, runtime.heap_allocator())
	run.port, run.path, run.configs, run.track = port, "/hello", configs[:], &track
	uc_probe_spawn(run, &r)
	testing.expect(t, sync.sema_wait_with_timeout(&run.heads_in, 30 * time.Second), "every head arrived")
	_ = async.cancel(&r, &run.task)
	testing.expect(t, sync.sema_wait_with_timeout(&run.done, 30 * time.Second), "the client task finished")
	testing.expectf(t, run.begin_error.kind == .None, "begin: %v", run.begin_error)
	for config, i in configs {
		testing.expectf(t, run.have[i], "%v: a head", config.protocols)
		testing.expectf(t, run.live[i], "%v: the head's fields are live after client_destroy", config.protocols)
		testing.expectf(t, run.same[i], "%v: and read as they did (%s)", config.protocols, string(run.field[i][:run.field_len[i]]))
	}
	testing.expect_value(t, async.h3_pool_destroy(pool).kind, async.Error_Kind.None)
	sync.mutex_lock(&track.mutex)
	left := len(track.allocation_map)
	sync.mutex_unlock(&track.mutex)
	testing.expectf(t, left == 0, "%d allocations left after every exchange was destroyed", left)
	uc_site_stop(t, site)
}

// The server sends GOAWAY with its answer to /goaway while /hold stays open on
// the same connection, which therefore drains for two seconds. The client
// dials a new connection for the requests after the GOAWAY instead of leaving
// them queued until the draining one is gone.
@(test)
client_dials_past_a_goaway :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = app.port}, protocols = {.H2}}}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/hold", timeout = 5 * time.Second},
		{client = 0, method = .GET, path = "/goaway", timeout = 5 * time.Second},
		{client = 0, method = .GET, path = "/hello", timeout = 5 * time.Second, after = 2},
		{client = 0, method = .GET, path = "/hello", timeout = 5 * time.Second, after = 2},
	}
	run := UC_Runner {
		port      = app.port,
		configs   = configs[:],
		jobs      = jobs[:],
		cleartext = true,
		// Time for the GOAWAY to reach the client.
		gap       = 200 * time.Millisecond,
	}
	uc_run(t, &run, &r)
	// /hold ends when the drain deadline resets it.
	for &j, i in jobs[1:] {
		took := time.tick_diff(j.began, j.ended)
		testing.expectf(t, j.error.kind == .None && j.status == 200, "request %d: %v %d (%v)", i, j.error, j.status, j.failure)
		testing.expectf(t, string(j.received[:]) == "hello\n", "request %d: %q", i, string(j.received[:]))
		testing.expectf(t, took < time.Second, "request %d took %v", i, took)
	}
	uc_free(&run)
	sync.lock(&app.mu)
	conns := app.conn_count
	sync.unlock(&app.mu)
	testing.expectf(t, conns >= 2, "connections: %d", conns)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// Two dials from one Client resolve its host through a nameserver that never
// answers: each sends its query with a fresh ID, not the same one from
// Client_Config.dial.dns_ids every time (a long-lived client would otherwise
// repeat its query IDs, which helps an off-path spoofer).
@(test)
client_dials_with_fresh_dns_ids :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	us_runtime(&r)
	nameserver, bound := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(bound == nil)
	defer net.close(nameserver)
	endpoint, named := net.bound_endpoint(nameserver)
	assert(named == nil)
	servers := []net.Endpoint{endpoint}
	ids := []u16{0x1111, 0x2222, 0x3333, 0x4444}
	dial := async.Dial_Config {
		host                = "fresh-ids.test",
		port                = 80,
		nameservers         = servers,
		dns_ids             = ids,
		dns_rounds          = 1,
		dns_attempt_timeout = 100 * time.Millisecond,
		family              = async.DNS_Family.A_Only,
	}
	configs := [?]async.Client_Config{{dial = dial, protocols = {.HTTP1}, dial_timeout = 300 * time.Millisecond}}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/", timeout = 5 * time.Second},
		{client = 0, method = .GET, path = "/", timeout = 5 * time.Second, after = 1},
	}
	run := UC_Runner {
		port      = 80,
		configs   = configs[:],
		jobs      = jobs[:],
		cleartext = true,
	}
	uc_run(t, &run, &r)
	for &j, i in jobs {
		testing.expectf(t, j.error.kind != .None, "request %d failed with its dial: %v", i, j.error)
	}
	uc_free(&run)
	end_runtime(t, &r)

	// The queries wait in the nameserver's socket.
	assert(net.set_blocking(nameserver, false) == nil)
	seen: [dynamic]u16
	defer delete(seen)
	for _ in 0 ..< 16 {
		packet: [512]u8
		n, _, error := net.recv_udp(nameserver, packet[:])
		if error != nil || n < 12 {
			break
		}
		append(&seen, u16(packet[0]) << 8 | u16(packet[1]))
	}
	testing.expectf(t, len(seen) >= 2, "queries: %v", seen[:])
	if len(seen) >= 2 {
		testing.expectf(t, seen[0] != seen[1], "both dials sent query ID %4x", seen[0])
	}
}

// A server whose certificate the client's roots do not trust, on each
// protocol: the request fails with a network error, never a bare
// .Invalid_Config, and Client_Failure.tls has the TLS failure.
@(test)
client_untrusted_certificate_keeps_the_tls_cause :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .H2, .H3}) {
		uc_site_stop(t, site)
		return
	}
	// Roots of another CA than the one behind the site's certificate.
	other := new(async.Root_Pool, runtime.heap_allocator())
	defer free(other, runtime.heap_allocator())
	assert(async.root_pool_parse(other, ROOT) == nil)
	defer async.root_pool_destroy(other)
	port := site.app.port
	dial := uc_dial(port, other)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.H2}},
		{dial = dial, protocols = {.H3}, h3_pool = &site.pool},
	}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/hello", timeout = 5 * time.Second},
		{client = 1, method = .GET, path = "/hello", timeout = 5 * time.Second},
		{client = 2, method = .GET, path = "/hello", timeout = 5 * time.Second},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	for &j in jobs {
		protocols := configs[j.client].protocols
		testing.expectf(t, j.error.kind == .Network_Error, "%v: %v", protocols, j.error)
		testing.expectf(t, j.failure.tls != nil, "%v: Client_Failure.tls: %v (%v)", protocols, j.failure.tls, j.failure)
	}
	uc_free(&run)
	uc_site_stop(t, site)
}
