package async_e2e

// Client_Config.body_idle_timeout over HTTP/1.1, HTTP/2 and HTTP/3: a
// response body that stalls after its head fails the exchange with
// .Deadline_Exceeded at the bound, while a caller that does not read its body
// for longer than the bound is never failed for it.

import "base:runtime"
import "core:log"
import "core:testing"
import "core:time"
import async "shared:async"

// The body idle bound these tests set, scaled under the address sanitizer as
// UC_STALL_DEADLINE is.
UI_BODY_IDLE :: 4 * time.Second when .Address in ODIN_SANITIZER_FLAGS else 500 * time.Millisecond

// /part answers 200 with a content-length of 100 and sends five octets, then
// nothing: each protocol's exchange reads the five octets and fails with
// .Deadline_Exceeded once the body stayed silent for body_idle_timeout, though
// the exchange itself has no deadline after its head (the client's default).
@(test)
client_body_idle_timeout_ends_a_stalled_body :: proc(t: ^testing.T) {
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
		{dial = dial, protocols = {.HTTP1}, body_idle_timeout = UI_BODY_IDLE},
		{dial = dial, protocols = {.H2}, body_idle_timeout = UI_BODY_IDLE},
		{dial = dial, protocols = {.H3}, h3_pool = &site.pool, body_idle_timeout = UI_BODY_IDLE},
	}
	expected := [?]async.Protocol{.HTTP1, .H2, .H3}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/part", timeout = -1},
		{client = 1, method = .GET, path = "/part", timeout = -1},
		{client = 2, method = .GET, path = "/part", timeout = -1},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	for &j in jobs {
		want := expected[j.client]
		took := time.tick_diff(j.began, j.ended)
		log.infof("%v: %v after %v, %d octets", want, j.error, took, len(j.received))
		testing.expectf(t, j.status == 200 && string(j.received[:]) == "part\n", "%v: the head and the first octets arrived: %d %q", want, j.status, string(j.received[:]))
		testing.expectf(t, j.error == .Deadline_Exceeded, "%v: %v", want, j.error)
		testing.expectf(t, j.bound && j.protocol == want, "%v: ran on %v", want, j.protocol)
		testing.expectf(t, took >= UI_BODY_IDLE - 50 * time.Millisecond && took < UC_STALL_LIMIT, "%v: failed after %v", want, took)
	}
	uc_free(&run)
	uc_site_stop(t, site)
}

// The body idle bound of the test below: past the gaps a loaded host puts
// between a server's writes (up to 0.5 s in a passing run under 8 parallel
// copies beside the e2e suite, 2 s at higher load), so that it only fires
// when the server stops; the caller's own wait is twice it and more.
UI_SPARED_IDLE :: 10 * time.Second when .Address in ODIN_SANITIZER_FLAGS else 5 * time.Second

// A caller that reads its body only once a /hello begun 2 * UI_SPARED_IDLE
// later answered leaves each protocol's flow control to hold the server back
// for twice the body idle bound and more: that wait is the caller's, so every
// download completes once it reads.
@(test)
client_body_idle_timeout_spares_a_caller_that_does_not_read :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .H2, .H3}, {write_timeout = 30 * time.Second}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	idle := UI_SPARED_IDLE
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}, body_idle_timeout = idle},
		{dial = dial, protocols = {.H2}, body_idle_timeout = idle},
		{dial = dial, protocols = {.H3}, h3_pool = &site.pool, body_idle_timeout = idle},
		{dial = dial, protocols = {.HTTP1}},
	}
	expected := [?]async.Protocol{.HTTP1, .H2, .H3}
	jobs := [?]UC_Job {
		{client = 3, method = .GET, path = "/hello", delay = 2 * idle + time.Second},
		{client = 0, method = .GET, path = "/stream", timeout = -1, read_after = 1},
		{client = 1, method = .GET, path = "/stream", timeout = -1, read_after = 1},
		{client = 2, method = .GET, path = "/stream", timeout = -1, read_after = 1},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	poll := &jobs[0]
	testing.expectf(t, poll.error == nil && poll.status == 200, "/hello answered: %v %d", poll.error, poll.status)
	for i in 1 ..< len(jobs) {
		j := &jobs[i]
		want := expected[j.client]
		took := time.tick_diff(j.began, j.ended)
		log.infof("%v: %v after %v, %d octets", want, j.error, took, len(j.received))
		testing.expectf(t, j.error == nil && len(j.received) == H1R_STREAM_BYTES, "%v: the download completed: %v, %d octets", want, j.error, len(j.received))
		testing.expectf(t, j.protocol == want, "%v: ran on %v", want, j.protocol)
		testing.expectf(t, took > 2 * idle, "%v: the caller held the body past the bound (%v)", want, took)
	}
	uc_free(&run)
	uc_site_stop(t, site)
}
