package async_e2e

// Unread DATA crowding an HTTP/2 connection window: while the application
// leaves some exchanges' bodies unread, the exchange it does read must keep
// receiving. The receiver returns its credit in batches of half a window;
// before it also returned credit once unread DATA crowded the window, more
// than half the window unread left the peer without window while the credit
// of what was read stayed held, and the read exchange stalled until its
// deadline.
//
// Each unread exchange stays within what a facade buffers per stream
// (H2_INPUT_SLOTS, 16 frames): DATA beyond that waits in the engine's event
// queue, in front of every other stream's events.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:strconv"
import "core:strings"
import "core:testing"
import "core:time"
import async "shared:async"

// Both cases run in one test, one after the other: they share h2w_state.
@(test)
h2_reads_one_stream_while_others_wait_unread :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	h2w_client(t)
	h2w_server(t)
}

// What the crowd handler shares between its requests (one case at a time
// uses it, on the server's one connection task).
H2W_State :: struct {
	body:      []u8,
	// /later requests wait for /sink to finish, then read.
	later:     [4]async.Deferred_Producer,
	later_n:   int,
	sink_done: bool,
	// Body octets each route read.
	sunk:      int,
	read:      [4]int,
}

h2w_state: ^H2W_State

H2W_Req :: struct {
	index:    int,
	deferred: bool,
	received: int,
}

// GET /size/N answers N octets; POST /sink reads its body and then wakes the
// /later requests; POST /later reads nothing until /sink finished.
h2w_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	s := h2w_state
	req := cast(^H2W_Req)r.user
	if async.request_closed(r) {
		if req != nil {
			free(req, runtime.heap_allocator())
			r.user = nil
		}
		return .Done
	}
	path := async.request_path(r)
	if strings.has_prefix(path, "/size/") {
		n, _ := strconv.parse_int(path[len("/size/"):])
		_ = async.response_bytes(w, 200, s.body[:min(n, len(s.body))])
		return .Done
	}
	if req == nil {
		req = new(H2W_Req, runtime.heap_allocator())
		r.user = req
		req.index = -1
	}
	later := path == "/later"
	if later && !s.sink_done {
		if !req.deferred {
			producer, error := async.request_defer(r)
			assert(error == nil)
			req.index = s.later_n
			s.later[s.later_n] = producer
			s.later_n += 1
			req.deferred = true
		}
		return .Waiting
	}
	buffer: [16384]u8
	for {
		n, error := async.request_body_read(r, buffer[:])
		switch error {
		case nil:
			req.received += n
			continue
		case .Pending:
			return .Waiting
		case .EOF:
		case:
			return .Done
		}
		break
	}
	if later {
		s.read[req.index] = req.received
	} else {
		s.sunk = req.received
		s.sink_done = true
		for &producer in s.later[:s.later_n] {
			_ = async.deferred_producer_complete(&producer)
			async.deferred_producer_release(&producer)
		}
	}
	out: [32]u8
	_ = async.response_text(w, 200, fmt.bprint(out[:], req.received))
	free(req, runtime.heap_allocator())
	r.user = nil

	return .Done
}

// Runs jobs over one cleartext HTTP/2 client against the crowd handler and
// returns how long the read exchange (job 0) took.
h2w_run :: proc(t: ^testing.T, jobs: []UC_Job) -> time.Duration {
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	state := new(H2W_State, runtime.heap_allocator())
	defer free(state, runtime.heap_allocator())
	state.body = ub_fill(4 << 20)
	defer delete(state.body, runtime.heap_allocator())
	h2w_state = state
	site.app.handler = h2w_handler
	us_runtime(&r)
	if added, roots_error := async.cert_pool_parse(&site.roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	assert(async.h3_pool_init(&site.pool, {}) == nil)
	if !us_start(t, &site.app, &r, {protocols = {.HTTP2}}) {
		uc_site_stop(t, site)
		return 0
	}
	configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = site.app.port}, protocols = {.HTTP2}}}
	run := UC_Runner {
		port      = site.app.port,
		configs   = configs[:],
		jobs      = jobs,
		cleartext = true,
	}
	uc_run(t, &run, &r)
	elapsed := time.tick_diff(jobs[0].began, jobs[0].ended)
	for &j, i in jobs {
		testing.expectf(t, j.error == nil && j.status == 200, "job %d (%s): %v %d (%v)", i, j.path, j.error, j.status, j.failure)
	}
	uc_free(&run)
	uc_site_stop(t, site)
	h2w_state = nil

	return elapsed
}

// The unified client downloads two responses on one connection and reads
// the first (1 MiB) to its end before it reads any of the second (192 KiB, 3/4
// of the client's 256 KiB window); then the same with two unread responses
// of 96 KiB. The read one completes inside its deadline, and the unread ones
// whole after it. A stalled read exchange fails at its 20 s deadline
// (h2w_run asserts no error), so its time is no bound of its own.
h2w_client :: proc(t: ^testing.T) {
	for unread in ([2][]int{{192 << 10}, {96 << 10, 96 << 10}}) {
		jobs := make([]UC_Job, 1 + len(unread), runtime.heap_allocator())
		defer delete(jobs, runtime.heap_allocator())
		jobs[0] = {method = .GET, path = "/size/1048576", timeout = 20 * time.Second}
		for n, i in unread {
			jobs[1 + i] = {method = .GET, path = fmt.tprintf("/size/%d", n), timeout = 30 * time.Second, read_after = 1}
		}
		elapsed := h2w_run(t, jobs)
		log.infof("client, unread %v: the read 1 MiB response took %v", unread, elapsed)
		testing.expectf(t, len(jobs[0].received) == 1 << 20 && jobs[0].error == nil, "the read response: %d octets in %v (%v)", len(jobs[0].received), elapsed, jobs[0].error)
		for n, i in unread {
			testing.expect_value(t, len(jobs[1 + i].received), n)
		}
	}
}

// The unified server receives three uploads of 240 KiB (720 KiB unread, over
// half its 1 MiB window) whose handlers read nothing until a fourth upload of
// 4 MiB was read to its end. The read upload completes inside its deadline;
// the others are read whole after it. A stalled upload fails at its 20 s
// deadline, so its time is no bound of its own.
h2w_server :: proc(t: ^testing.T) {
	body := ub_fill(4 << 20)
	defer delete(body, runtime.heap_allocator())
	UNREAD :: 240 << 10
	jobs: [4]UC_Job
	jobs[0] = {method = .POST, path = "/sink", body = body, timeout = 20 * time.Second}
	for i in 1 ..< len(jobs) {
		jobs[i] = {method = .POST, path = "/later", body = body[:UNREAD], timeout = 30 * time.Second}
	}
	state_read: [4]int
	sunk := 0
	elapsed := h2w_run_server(t, jobs[:], &sunk, &state_read)
	log.infof("server, 3 x %d unread: the read 4 MiB upload took %v", UNREAD, elapsed)
	testing.expectf(t, sunk == len(body) && jobs[0].error == nil, "the read upload: %d octets in %v (%v)", sunk, elapsed, jobs[0].error)
	for i in 0 ..< 3 {
		testing.expect_value(t, state_read[i], UNREAD)
	}
}

// h2w_run, keeping what the handler read.
h2w_run_server :: proc(t: ^testing.T, jobs: []UC_Job, sunk: ^int, read: ^[4]int) -> time.Duration {
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	state := new(H2W_State, runtime.heap_allocator())
	defer free(state, runtime.heap_allocator())
	h2w_state = state
	site.app.handler = h2w_handler
	us_runtime(&r)
	if added, roots_error := async.cert_pool_parse(&site.roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	assert(async.h3_pool_init(&site.pool, {}) == nil)
	if !us_start(t, &site.app, &r, {protocols = {.HTTP2}}) {
		uc_site_stop(t, site)
		return 0
	}
	configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = site.app.port}, protocols = {.HTTP2}}}
	run := UC_Runner {
		port      = site.app.port,
		configs   = configs[:],
		jobs      = jobs,
		cleartext = true,
	}
	uc_run(t, &run, &r)
	elapsed := time.tick_diff(jobs[0].began, jobs[0].ended)
	for &j, i in jobs {
		testing.expectf(t, j.error == nil && j.status == 200, "job %d (%s): %v %d (%v)", i, j.path, j.error, j.status, j.failure)
	}
	uc_free(&run)
	uc_site_stop(t, site)
	sunk^, read^ = state.sunk, state.read
	h2w_state = nil

	return elapsed
}
