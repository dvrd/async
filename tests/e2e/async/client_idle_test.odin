package async_e2e

// Client_Config.body_idle_timeout over HTTP/1.1, HTTP/2 and HTTP/3: a
// response body that stalls after its head fails the exchange with
// .Deadline_Exceeded at the bound, while a caller that does not read its body
// for longer than the bound is never failed for it.

import "base:runtime"
import "core:log"
import "core:net"
import "core:sync"
import "core:thread"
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

// /late-body's rest comes this long after the request arrived.
US_LATE_BODY :: 2500 * time.Millisecond

// /late-body: a head and "part\n" of a 100-octet body at once, the other 95
// octets US_LATE_BODY after the request arrived (a Deferred completed by a
// thread wakes the handler then).
us_late_body :: proc(r: ^async.Server_Request, w: ^async.Server_Response, q: ^US_Req) -> async.Resume_Result {
	if !q.streaming {
		assert(async.response_exchange_init(w, &q.x) == nil)
		assert(async.exchange_respond(&q.x, {status = 200, content_length = 100}) == nil)
		chunk, copied := async.owned_copy_bounded(transmute([]u8)string("part\n"), 5)
		assert(copied == nil)
		assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
		assert(async.response_send(w, &q.x) == nil)
		q.streaming = true
		producer, error := async.request_defer(r)
		assert(error == nil)
		job := new(async.Deferred_Producer, runtime.heap_allocator())
		job^ = producer
		thread.run_with_poly_data(job, proc(job: ^async.Deferred_Producer) {
			time.sleep(US_LATE_BODY)
			async.deferred_producer_complete(job)
			async.deferred_producer_release(job)
			free(job, runtime.heap_allocator())
		})
		return .Waiting
	}
	if time.tick_since(q.started) < US_LATE_BODY {
		return .Waiting
	}
	rest: [95]u8
	for &b in rest {
		b = 'r'
	}
	chunk, copied := async.owned_copy_bounded(rest[:], len(rest))
	assert(copied == nil)
	assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
	_ = async.exchange_finish(&q.x)
	q.answered = true
	return .Waiting
}

// The client task held, not the server silent: each protocol's exchange
// reads five octets of /late-body, finds nothing and arms its 4 s body idle
// bound; once all three did, the client's runtime, one worker, is held 7 s by
// another task
// while the server sends the other 95 octets into the socket. The bound
// counts the time on its ticks, at most one (1 s) for a check that came
// late because the client did not run (Idle_Clock), so the download
// completes. The bound leaves the server some 10 s to send its 95 octets: at
// 2 s, a server the loaded host ran late had not sent them when the client
// ran again, and a client cannot tell that from a silent one. Before, a 4 s
// wall-clock deadline had passed when the client
// ran again, and the exchange failed with .Deadline_Exceeded with the rest
// of the body waiting in its socket. A server that really is silent still
// ends the exchange (client_body_idle_timeout_ends_a_stalled_body).
@(test)
client_body_idle_timeout_spares_a_held_client :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .H2, .H3}) {
		uc_site_stop(t, site)
		return
	}
	client: async.Runtime
	assert(async.init(&client, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	assert(async.start(&client) == nil)
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}, body_idle_timeout = 4 * time.Second},
		{dial = dial, protocols = {.H2}, body_idle_timeout = 4 * time.Second},
		{dial = dial, protocols = {.H3}, h3_pool = &site.pool, body_idle_timeout = 4 * time.Second},
	}
	expected := [?]async.Protocol{.HTTP1, .H2, .H3}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/late-body", timeout = -1},
		{client = 1, method = .GET, path = "/late-body", timeout = -1},
		{client = 2, method = .GET, path = "/late-body", timeout = -1},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	hog := H2O_Hog{hold = 7 * time.Second}
	hog.task = {data = &hog, resume = h2o_hog_resume}
	Holder :: struct {
		r:    ^async.Runtime,
		hog:  ^H2O_Hog,
		jobs: []UC_Job,
	}
	holding := Holder{&client, &hog, jobs[:]}
	holder := thread.create_and_start_with_poly_data(&holding, proc(h: ^Holder) {
		// Once every exchange read its five octets and armed its bound (a
		// hang guard bounds the wait): the rest comes 2.5 s after each
		// request arrived, mostly while the client is held. A host that ran
		// the client late is not mistaken for this test's hold.
		began := time.tick_now()
		for time.tick_since(began) < 60 * time.Second {
			read := true
			for &j in h.jobs {
				read = read && sync.atomic_load(&j.received_count) >= 5
			}
			if read {
				break
			}
			time.sleep(10 * time.Millisecond)
		}
		assert(async.spawn(h.r, &h.hog.task) == nil)
	})
	uc_run(t, &run, &client)
	thread.join(holder)
	thread.destroy(holder)
	for &j in jobs {
		want := expected[j.client]
		log.infof("%v, the client held 7 s: %v, %d octets after %v", want, j.error, len(j.received), time.tick_diff(j.began, j.ended))
		testing.expectf(t, j.error == nil && len(j.received) == 100 && string(j.received[:5]) == "part\n", "%v: the download completed: %v, %d octets", want, j.error, len(j.received))
		testing.expectf(t, j.protocol == want, "%v: ran on %v", want, j.protocol)
	}
	uc_free(&run)
	end_runtime(t, &client)
	uc_site_stop(t, site)
}

// A UDP relay between an HTTP/3 client and the server that, once flooding
// is set, also sends the client copies of a datagram the server sent
// earlier, without pause, from UI_FLOOD_THREADS threads: the client drops
// each one, but its socket is never found empty and every pass of its
// exchange takes datagrams.
UI_Flood_Relay :: struct {
	outer:     net.UDP_Socket,
	inner:     net.UDP_Socket,
	port:      int,
	server:    net.Endpoint,
	client:    net.Endpoint,
	have:      bool,
	lock:      sync.Mutex,
	stop:      bool,
	// The job whose octets arm the flood, and how many it must have read.
	job:       ^UC_Job,
	arm_at:    int,
	flooding:  bool,
	// The flood ran out its hang guard before the job ended.
	expired:   bool,
	junk:      int,
	// The largest 1-RTT datagram the server sent, which the flood replays.
	replay:    [2048]u8,
	replay_n:  int,
	threads:   [UI_FLOOD_THREADS]^thread.Thread,
}

UI_FLOOD_THREADS :: 2

// A hang guard: the flood goes on at most this long, well inside the
// connection's own idle timeout (30 s), which would end the exchange too.
UI_FLOOD_GUARD :: 10 * time.Second

ui_flood_relay_start :: proc(relay: ^UI_Flood_Relay, server_port: int) -> bool {
	relay.server = {net.IP4_Loopback, server_port}
	outer, outer_error := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	if outer_error != nil {
		return false
	}
	inner, inner_error := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	if inner_error != nil {
		net.close(outer)
		return false
	}
	relay.outer, relay.inner = outer, inner
	endpoint, bound_error := net.bound_endpoint(outer)
	assert(bound_error == nil)
	relay.port = endpoint.port
	assert(net.set_blocking(outer, false) == nil)
	assert(net.set_blocking(inner, false) == nil)
	relay.threads[0] = thread.create_and_start_with_poly_data(relay, ui_flood_relay_forward)
	for index in 1 ..< UI_FLOOD_THREADS {
		relay.threads[index] = thread.create_and_start_with_poly_data(relay, ui_flood_relay_junk)
	}
	return true
}

ui_flood_relay_stop :: proc(relay: ^UI_Flood_Relay) {
	sync.atomic_store(&relay.stop, true)
	for worker in relay.threads {
		thread.join(worker)
		thread.destroy(worker)
	}
	net.close(relay.outer)
	net.close(relay.inner)
}

// Forwards both ways, arms the flood once the job read arm_at octets, and
// floods.
ui_flood_relay_forward :: proc(relay: ^UI_Flood_Relay) {
	buffer: [2048]u8
	armed: time.Tick
	for !sync.atomic_load(&relay.stop) {
		if n, from, error := net.recv_udp(relay.outer, buffer[:]); error == nil && n > 0 {
			sync.lock(&relay.lock)
			relay.client, relay.have = from, true
			sync.unlock(&relay.lock)
			_, _ = net.send_udp(relay.inner, buffer[:n], relay.server)
		}
		if n, _, error := net.recv_udp(relay.inner, buffer[:]); error == nil && n > 0 {
			sync.lock(&relay.lock)
			client, have := relay.client, relay.have
			sync.unlock(&relay.lock)
			if have {
				_, _ = net.send_udp(relay.outer, buffer[:n], client)
			}
			if buffer[0] & 0x80 == 0 && !sync.atomic_load(&relay.flooding) && n >= relay.replay_n {
				sync.lock(&relay.lock)
				relay.replay_n = copy(relay.replay[:], buffer[:n])
				sync.unlock(&relay.lock)
			}
		}
		if !sync.atomic_load(&relay.flooding) {
			if sync.atomic_load(&relay.job.received_count) >= relay.arm_at {
				armed = time.tick_now()
				sync.atomic_store(&relay.flooding, true)
			}
			continue
		}
		if sync.atomic_load(&relay.job.done) {
			continue
		}
		if time.tick_since(armed) > UI_FLOOD_GUARD {
			sync.atomic_store(&relay.expired, true)
			sync.atomic_store(&relay.flooding, false)
			sync.atomic_store(&relay.arm_at, max(int))
			continue
		}
		ui_flood_relay_burst(relay)
	}
}

ui_flood_relay_junk :: proc(relay: ^UI_Flood_Relay) {
	for !sync.atomic_load(&relay.stop) {
		if sync.atomic_load(&relay.flooding) && !sync.atomic_load(&relay.job.done) {
			ui_flood_relay_burst(relay)
		} else {
			time.sleep(time.Millisecond)
		}
	}
}

// 64 datagrams made from the server's largest 1-RTT datagram from before
// the flood: its connection ID, then octets that change from one to the
// next where the header protection takes its sample, padded to 1200 octets,
// so that each one decodes to another packet number and fails
// authentication only once the client decrypted all of it.
ui_flood_relay_burst :: proc(relay: ^UI_Flood_Relay) {
	junk: [1200]u8
	sync.lock(&relay.lock)
	client := relay.client
	copy(junk[:], relay.replay[:relay.replay_n])
	sync.unlock(&relay.lock)
	for index in 0 ..< 64 {
		junk[20] = u8(index)
		junk[21] = u8(sync.atomic_load(&relay.junk))
		_, _ = net.send_udp(relay.outer, junk[:], client)
	}
	sync.atomic_add(&relay.junk, 64)
}

// The HTTP/3 body idle bound under a flood: /part sends its head and five
// octets of a 100-octet body, then nothing, while a relay sends the client
// copies of an old datagram without pause. Every pass of the exchange takes datagrams,
// none of them body octets, so the body stayed silent and the exchange fails
// with .Deadline_Exceeded at the bound, while the flood still runs. Before,
// a pass that took datagrams yielded before it checked the bound, and a
// client whose socket was never found empty was never charged.
@(test)
client_body_idle_timeout_ends_a_stalled_body_under_a_datagram_flood :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .H3}) {
		uc_site_stop(t, site)
		return
	}
	relay := new(UI_Flood_Relay, runtime.heap_allocator())
	defer free(relay, runtime.heap_allocator())
	jobs := [?]UC_Job{{client = 0, method = .GET, path = "/part", timeout = -1}}
	relay.job, relay.arm_at = &jobs[0], 5
	if !testing.expect(t, ui_flood_relay_start(relay, site.app.quic_port), "the relay started") {
		uc_site_stop(t, site)
		return
	}
	configs := [?]async.Client_Config {
		{dial = uc_dial(relay.port, &site.roots), protocols = {.H3}, h3_pool = &site.pool, body_idle_timeout = UI_BODY_IDLE},
	}
	run := UC_Runner {
		port    = relay.port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	flooding := sync.atomic_load(&relay.flooding)
	expired := sync.atomic_load(&relay.expired)
	ui_flood_relay_stop(relay)
	j := &jobs[0]
	log.infof("under a flood of %d datagrams: %v after %v, %d octets", relay.junk, j.error, time.tick_diff(j.began, j.ended), len(j.received))
	testing.expectf(t, j.status == 200 && string(j.received[:]) == "part\n", "the head and the first octets arrived: %d %q", j.status, string(j.received[:]))
	testing.expectf(t, j.error == .Deadline_Exceeded, "the stalled body: %v", j.error)
	testing.expectf(t, j.bound && j.protocol == .H3, "ran on %v", j.protocol)
	// The flood may not have begun when the bound fired on a loaded host;
	// what matters is that the bound did not wait for the flood to end.
	testing.expectf(t, !expired, "the bound fired only after the flood stopped (flooding %v)", flooding)
	uc_free(&run)
	uc_site_stop(t, site)
}

// The pace of the download below: H1R_STREAM_BYTES at this many octets a
// second takes some 35 s, past CLIENT_H3_TIMEOUT.
UI_LONG_PACE :: 120_000

// A download without a deadline that keeps moving is not bounded once its
// head arrived, over HTTP/3 as over HTTP/1.1 and HTTP/2: CLIENT_H3_TIMEOUT
// (30 s) bounds the HTTP/3 attempt only until the head, and from there
// body_idle_timeout guards the body (client_body_idle_timeout_ends_a_stalled_body).
// The caller reads /stream at UI_LONG_PACE, so the server sends it at that
// pace through flow control and the body never stays silent for the bound.
// Before, the exchange failed with .Deadline_Exceeded at 30 s, mid-body.
@(test)
client_h3_download_without_a_deadline_outlives_the_head_bound :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 600 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .H3}, {write_timeout = 120 * time.Second}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	// The body idle bound is a hang guard here: it is not what the test is
	// about, and at 5 s a host at load 160 held the server long enough to
	// reach it mid-body.
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.H3}, h3_pool = &site.pool, body_idle_timeout = 60 * time.Second},
	}
	jobs := [?]UC_Job{{client = 0, method = .GET, path = "/stream", timeout = -1, pace = UI_LONG_PACE}}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	j := &jobs[0]
	took := time.tick_diff(j.began, j.ended)
	log.infof("H3 download at %d octets a second: %v after %v, %d octets", UI_LONG_PACE, j.error, took, len(j.received))
	testing.expectf(t, j.error == nil && len(j.received) == H1R_STREAM_BYTES, "the download completed: %v, %d octets after %v", j.error, len(j.received), took)
	testing.expectf(t, j.protocol == .H3, "ran on %v", j.protocol)
	testing.expectf(t, took > 30 * time.Second, "the download outlived CLIENT_H3_TIMEOUT: %v", took)
	uc_free(&run)
	uc_site_stop(t, site)
}
