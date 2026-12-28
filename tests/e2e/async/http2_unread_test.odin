package async_e2e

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

H2U_State :: struct {
	body:      []u8,
	later:     [H2U_MAX_UNREAD]async.Deferred_Producer,
	waiting:   [H2U_MAX_UNREAD]bool,
	later_n:   int,
	sink_done: bool,
	released:  bool,
	sunk:      int,
	read:      [H2U_MAX_UNREAD]int,
	ignored:   int,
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

h2u_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	s := h2u_state
	req := cast(^H2U_Req)r.user
	if async.request_closed(r) {
		if req != nil {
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
		_ = async.response_bytes(w, .OK, s.body[:min(n, len(s.body))])
		return .Done
	}
	if path == "/ignore" {
		_ = async.response_text(w, .OK, "ignored")
		s.ignored += 1
		return .Done
	}
	if path == "/release" {
		s.released = true
		for i in 0 ..< s.later_n {
			h2u_wake(s, i)
		}
		_ = async.response_text(w, .OK, "released")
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
		_ = async.response_text(w, .OK, fmt.bprint(out[:], req.received))
	case "/trail":
		trailers := async.request_trailers(r)
		ok := len(trailers) == 1 && trailers[0].name == "x-t" && trailers[0].value == "1"
		_ = async.response_text(w, .OK, "trailers" if ok else "no trailers")
	case:
		s.sunk = req.received
		s.sink_done = true
		for i in 0 ..< s.later_n {
			h2u_wake(s, i)
		}
		_ = async.response_text(w, .OK, fmt.bprint(out[:], req.received))
	}
	free(req, runtime.heap_allocator())
	r.user = nil

	return .Done
}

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
		started = uc_site_start(t, site, &r, {.HTTP2}, http2 = http2, memory_limit = US_LARGE_ANSWERS_MEMORY)
	} else {
		us_runtime(&r)
		if added, roots_error := async.cert_pool_parse(&site.roots, H3E_CERT); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		assert(async.h3_pool_init(&site.pool, {}) == nil)
		started = us_start(t, &site.app, &r, {protocols = {.HTTP2}, http2 = http2, memory_limit = US_LARGE_ANSWERS_MEMORY})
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
		if j.path == "/ignore" || j.path == "/abandon" {
			continue
		}
		testing.expectf(t, j.error == nil && j.status == 200, "job %d (%s): %v %d (%v)", i, j.path, j.error, j.status, j.failure)
	}
	uc_site_stop(t, site)
}

H2U_FULL_DELAY :: 500 * time.Millisecond

H2U_READ_DEADLINE :: 90 * time.Second
H2U_UNREAD_DEADLINE :: 100 * time.Second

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

@(test)
h2_reads_one_stream_while_others_stay_unread :: proc(t: ^testing.T) {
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
