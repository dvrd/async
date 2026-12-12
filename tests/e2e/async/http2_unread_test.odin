package async_e2e

// Streams the application does not read, on one HTTP/2 connection, never stop
// another stream's DATA, headers or trailers (plan 079). Each holds at most
// its 64 KiB stream window, so on the server's 1 MiB budget a stream being
// read keeps receiving while 15 are unread; 16 fill the budget, and then only
// DATA waits, as flow control intends, until they are read. Before, a facade
// buffered 16 DATA frames per stream and left the next one at the head of the
// engine's event queue, where it held back the events of every other stream:
// one unread 600 KiB upload stalled a concurrent 4 MiB upload until its
// deadline. The client's budget is 16 MiB: 256 unread streams would fill it,
// so its cases stay short of full (the engine tests cover a full one).
//
// The unified server and client, over TCP (prior knowledge) and TLS, both
// ways: uploads the server's handlers leave unread, and responses the
// client leaves unread.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:strconv"
import "core:strings"
import "core:testing"
import "core:time"
import async "shared:async"

H2U_READ :: 4 << 20
H2U_MAX_UNREAD :: 16

// What the handler shares between its requests (one case at a time uses it,
// on the server's one connection task).
H2U_State :: struct {
	body:      []u8,
	later:     [H2U_MAX_UNREAD]async.Deferred_Producer,
	waiting:   [H2U_MAX_UNREAD]bool,
	later_n:   int,
	sink_done: bool,
	// GET /release lets every /later read before /sink is done.
	released:  bool,
	sunk:      int,
	read:      [H2U_MAX_UNREAD]int,
	// /ignore requests answered.
	ignored:   int,
	// Requests that closed while their producer was held.
	abandoned: int,
}

h2u_state: ^H2U_State

H2U_Req :: struct {
	index:    int,
	received: int,
}

h2u_wake :: proc(s: ^H2U_State, index: int) {
	if s.waiting[index] {
		_ = async.deferred_producer_complete(&s.later[index])
		async.deferred_producer_release(&s.later[index])
		s.waiting[index] = false
	}
}

// GET /size/N answers N octets of the body; POST /sink reads its body and
// then wakes every /later; POST /later reads nothing until /sink is done (the
// all of them also once /release came); /trail answers whether its trailers
// arrived.
h2u_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	s := h2u_state
	req := cast(^H2U_Req)r.user
	if async.request_closed(r) {
		if req != nil {
			// A request that closes while it waits (its client gave up, or
			// the connection ended) gives its producer back: nothing will
			// complete it now.
			if req.index >= 0 && s.waiting[req.index] {
				async.deferred_producer_release(&s.later[req.index])
				s.waiting[req.index] = false
				s.abandoned += 1
			}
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
	if path == "/ignore" {
		// Answers without reading the body (h2u_ignored_case).
		_ = async.response_text(w, 200, "ignored")
		s.ignored += 1
		return .Done
	}
	if path == "/release" {
		s.released = true
		for i in 0 ..< s.later_n {
			h2u_wake(s, i)
		}
		_ = async.response_text(w, 200, "released")
		return .Done
	}
	if req == nil {
		req = new(H2U_Req, runtime.heap_allocator())
		r.user = req
		req.index = -1
		if path == "/later" || path == "/abandon" {
			req.index = s.later_n
			s.later_n += 1
		}
	}
	later := path == "/later" || path == "/abandon"
	if later && !s.sink_done && !s.released {
		if !s.waiting[req.index] {
			producer, error := async.request_defer(r)
			assert(error == nil)
			s.later[req.index] = producer
			s.waiting[req.index] = true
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
			// The read failed (the stream was reset, the connection ended):
			// the request is done, and its record goes with it.
			free(req, runtime.heap_allocator())
			r.user = nil
			return .Done
		}
		break
	}
	out: [64]u8
	switch path {
	case "/later":
		s.read[req.index] = req.received
		_ = async.response_text(w, 200, fmt.bprint(out[:], req.received))
	case "/trail":
		trailers := async.request_trailers(r)
		ok := len(trailers) == 1 && trailers[0].name == "x-t" && trailers[0].value == "1"
		_ = async.response_text(w, 200, "trailers" if ok else "no trailers")
	case:
		s.sunk = req.received
		s.sink_done = true
		for i in 0 ..< s.later_n {
			h2u_wake(s, i)
		}
		_ = async.response_text(w, 200, fmt.bprint(out[:], req.received))
	}
	free(req, runtime.heap_allocator())
	r.user = nil

	return .Done
}

// The unified server on the handler and a unified client to it, both
// speaking HTTP/2 only, over TLS or cleartext; runs jobs and stops both. The
// caller frees what the jobs received (uc_free) once it checked it.
h2u_run :: proc(
	t: ^testing.T,
	tls: bool,
	jobs: []UC_Job,
	state: ^H2U_State,
	http2: async.H2_Server_Config = {},
) {
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	h2u_state = state
	defer h2u_state = nil
	site.app.handler = h2u_handler
	started := false
	if tls {
		started = uc_site_start(t, site, &r, {.HTTP2}, http2 = http2)
	} else {
		us_runtime(&r)
		if added, roots_error := async.cert_pool_parse(&site.roots, H3E_CERT); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		assert(async.h3_pool_init(&site.pool, {}) == nil)
		started = us_start(t, &site.app, &r, {protocols = {.HTTP2}, http2 = http2})
	}
	if !started {
		uc_site_stop(t, site)
		return
	}
	limits := async.H2_CLIENT_DEFAULT_LIMITS
	limits.streams = 24
	configs := [?]async.Client_Config{{protocols = {.HTTP2}, http2 = {limits = limits}}}
	configs[0].dial = uc_dial(site.app.port, &site.roots) if tls else async.Dial_Config{host = "127.0.0.1", port = site.app.port}
	run := UC_Runner {
		port      = site.app.port,
		configs   = configs[:],
		jobs      = jobs,
		cleartext = !tls,
	}
	uc_run(t, &run, &r)
	for &j, i in jobs {
		// The client of an /ignore request learns of the early answer from a
		// write (.Peer_Closed): h2u_ignored_case checks the server's side.
		if j.path == "/ignore" || j.path == "/abandon" {
			continue
		}
		testing.expectf(t, j.error == nil && j.status == 200, "job %d (%s): %v %d (%v)", i, j.path, j.error, j.status, j.failure)
	}
	uc_site_stop(t, site)
}

// The extra jobs a case whose unread streams fill the connection window
// runs: a request without a body, begun once the window is full, then one
// with trailers once it is done, and /release (or, the other way, the read
// of the unread responses) once that one is done. A request the full window
// held back would never be done, nor anything after it, and every job would
// end at its deadline. The streams that hold the window are not known in
// advance, so every unread stream is then read; reading any one that holds
// DATA would do.
H2U_FULL_DELAY :: 500 * time.Millisecond

// The deadlines are only a guard against a hang, not a measure of speed: an
// unread stream that held the read one back would hold it until a deadline,
// and the read one's is the earlier, so it fails. Each case shows that the
// read stream completes while the others stay unread (they are read only
// once it is done), not how fast: on a loaded host the 36 MiB of the
// full-window TLS case took up to 29 s, and the 4 MiB beside fifteen unread
// streams up to 8 s.
H2U_READ_DEADLINE :: 90 * time.Second
H2U_UNREAD_DEADLINE :: 100 * time.Second

// The server leaves uploads of the given sizes unread while it reads one of
// 4 MiB. The read upload completes; with the connection window full, the
// requests begun then complete before the release, and it completes once the
// unread uploads are read. Every unread upload is read whole.
h2u_server_case :: proc(t: ^testing.T, tls: bool, unread: []int, full: bool) {
	body := ub_fill(H2U_READ)
	defer delete(body, runtime.heap_allocator())
	state := new(H2U_State, runtime.heap_allocator())
	defer free(state, runtime.heap_allocator())
	state.body = body
	n := len(unread)
	extra := 3 if full else 0
	jobs := make([]UC_Job, 1 + n + extra, runtime.heap_allocator())
	defer delete(jobs, runtime.heap_allocator())
	jobs[0] = {method = .POST, path = "/sink", body = body, timeout = H2U_READ_DEADLINE}
	for size, i in unread {
		jobs[1 + i] = {method = .POST, path = "/later", body = body[:size], timeout = H2U_UNREAD_DEADLINE}
	}
	trailers := []async.HTTP_Header{{"x-t", "1"}}
	if full {
		jobs[1 + n] = {method = .GET, path = "/size/16", delay = H2U_FULL_DELAY, timeout = H2U_READ_DEADLINE}
		// No body: a request's DATA waits for the full window, its trailers
		// do not.
		jobs[2 + n] = {method = .PUT, path = "/trail", trailers = trailers, after = 2 + n, timeout = H2U_READ_DEADLINE}
		jobs[3 + n] = {method = .GET, path = "/release", after = 3 + n, timeout = H2U_READ_DEADLINE}
	}
	h2u_run(t, tls, jobs, state)
	defer uc_free(&UC_Runner{jobs = jobs})
	reader := &jobs[0]
	elapsed := time.tick_diff(reader.began, reader.ended)
	log.infof("server, tls %v, unread %v: the read 4 MiB upload took %v", tls, unread, elapsed)
	testing.expectf(t, state.sunk == H2U_READ, "tls %v, unread %v: the read upload: %d octets", tls, unread, state.sunk)
	for size, i in unread {
		testing.expectf(t, state.read[i] == size, "tls %v, unread %v: upload %d read %d", tls, unread, i, state.read[i])
	}
	if full {
		trail := &jobs[2 + n]
		testing.expectf(t, string(trail.received[:]) == "trailers", "the trailers arrived: %q", string(trail.received[:]))
	}
}

// The client leaves responses of the given sizes unread while it reads one
// of 4 MiB; the same checks the other way. With the window full, a response
// without a body arrives before the unread ones are read, and the read one
// completes once the unread responses are read.
h2u_client_case :: proc(t: ^testing.T, tls: bool, unread: []int, full: bool) {
	body := ub_fill(H2U_READ)
	defer delete(body, runtime.heap_allocator())
	state := new(H2U_State, runtime.heap_allocator())
	defer free(state, runtime.heap_allocator())
	state.body = body
	n := len(unread)
	extra := 2 if full else 0
	jobs := make([]UC_Job, 1 + n + extra, runtime.heap_allocator())
	defer delete(jobs, runtime.heap_allocator())
	jobs[0] = {method = .GET, path = fmt.tprintf("/size/%d", H2U_READ), timeout = H2U_READ_DEADLINE}
	for size, i in unread {
		jobs[1 + i] = {method = .GET, path = fmt.tprintf("/size/%d", size), timeout = H2U_UNREAD_DEADLINE, read_after = 1}
	}
	if full {
		jobs[1 + n] = {method = .GET, path = "/size/0", delay = H2U_FULL_DELAY, timeout = H2U_READ_DEADLINE}
		jobs[2 + n] = {method = .GET, path = "/size/0", after = 2 + n, timeout = H2U_READ_DEADLINE}
		// The unread responses are read once the second request is done.
		for i in 0 ..< n {
			jobs[1 + i].read_after = 3 + n
		}
	}
	h2u_run(t, tls, jobs, state)
	defer uc_free(&UC_Runner{jobs = jobs})
	reader := &jobs[0]
	elapsed := time.tick_diff(reader.began, reader.ended)
	log.infof("client, tls %v, unread %v: the read 4 MiB response took %v", tls, unread, elapsed)
	whole := len(reader.received) == H2U_READ && string(reader.received[:]) == string(body)
	testing.expectf(t, whole, "tls %v, unread %v: the read response: %d octets", tls, unread, len(reader.received))
	for size, i in unread {
		j := &jobs[1 + i]
		testing.expectf(t, string(j.received[:]) == string(body[:size]), "tls %v, unread %v: response %d: %d octets", tls, unread, i, len(j.received))
	}
}

H2U_Case :: struct {
	unread: []int,
	// The unread streams hold the whole connection window.
	full:   bool,
}

H2U_TWO :: 2 << 20
h2u_fifteen := [15]int{0 ..< 15 = H2U_TWO}
h2u_sixteen := [16]int{0 ..< 16 = H2U_TWO}

h2u_server_cases := [4]H2U_Case {
	{unread = {600 << 10}},
	{unread = {H2U_TWO}},
	{unread = h2u_fifteen[:]},
	{unread = h2u_sixteen[:], full = true},
}

h2u_client_cases := [3]H2U_Case {
	{unread = {600 << 10}},
	{unread = {H2U_TWO}},
	{unread = {H2U_TWO, H2U_TWO, H2U_TWO, H2U_TWO, H2U_TWO, H2U_TWO, H2U_TWO, H2U_TWO}},
}

// Both directions run in one test, one case after another: they share
// h2u_state.
@(test)
h2_reads_one_stream_while_others_stay_unread :: proc(t: ^testing.T) {
	// Hang guards only (H2U_READ_DEADLINE): the cases take a few seconds
	// each on an idle host.
	testing.set_fail_timeout(t, 900 * time.Second)
	defer free_all(context.temp_allocator)
	for tls in ([2]bool{false, true}) {
		for c in h2u_server_cases {
			h2u_server_case(t, tls, c.unread, c.full)
		}
		for c in h2u_client_cases {
			h2u_client_case(t, tls, c.unread, c.full)
		}
	}
	h2u_ignored_case(t)
	h2u_abandoned_case(t)
}

// A request that closes while its handler holds the request's producer
// (request_defer) gives the producer back on its closed call, as each
// producer must be released. The server's own response_timeout ends the
// request, so it closes only once its handler waits: a client that gave up
// first could do so before the request even reached the server (a TLS
// handshake under load), and then nothing was held. Run under the leak
// sanitizer, a producer kept leaks the Deferred's state.
h2u_abandoned_case :: proc(t: ^testing.T) {
	body := ub_fill(1024)
	defer delete(body, runtime.heap_allocator())
	state := new(H2U_State, runtime.heap_allocator())
	defer free(state, runtime.heap_allocator())
	for tls in ([2]bool{false, true}) {
		state^ = {body = body}
		jobs := [1]UC_Job{{method = .POST, path = "/abandon", body = body, timeout = H2U_READ_DEADLINE}}
		h2u_run(t, tls, jobs[:], state, {response_timeout = 300 * time.Millisecond})
		uc_free(&UC_Runner{jobs = jobs[:]})
		testing.expectf(t, jobs[0].error != nil, "tls %v: the abandoned request was answered", tls)
		testing.expectf(t, state.abandoned == 1, "tls %v: %d requests closed while waiting", tls, state.abandoned)
	}
}
