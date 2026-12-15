package async_e2e

// The HTTP/2 client facade (src/http2_client.odin) over real loopback
// sockets: against a libnghttp2 server (tests/integration/http/v2/peer_nghttp2.c,
// built with clang as the interop suite builds it) for concurrent GETs on one
// connection, a pushed POST body with trailers, a response larger than the
// receive window, a cancel mid-body, the server's GOAWAY after N requests and
// an exchange the caller never reads; against the plan 021 server facade in
// the same process for requests and an RFC 8441 tunnel; and against a small
// server of this file for a gzip response the client decodes.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import http "shared:async/http"
import owned "shared:async/owned"

// --- the client task ---

// Runs on the client task before h2_client_resume, on every resume. True when
// the scenario is over and its exchanges are destroyed: the client closes.
H2C_Step :: #type proc(h: ^H2C) -> bool

H2C :: struct {
	task:      async.Task,
	r:         ^async.Runtime,
	port:      int,
	config:    async.H2_Client_Config,
	stream:    async.Stream,
	client:    async.H2_Client,
	step:      H2C_Step,
	user:      rawptr,
	// The dial's deadline from its start; zero is 5 s.
	dial_timeout: time.Duration,
	dialing:   bool,
	serving:   bool,
	closed:    bool,
	error:     async.Error,
	resumes:   int,
	quiescent: bool,
	// h2_client_failure when the task retired, before h2_client_destroy.
	final:     H2C_Ended,
	// When the task retired (on_done).
	retired:   time.Tick,
	finished:  sync.Sema,
}

h2c_resume :: proc(data: rawptr) -> async.Resume_Result {
	h := cast(^H2C)data
	h.resumes += 1
	if !h.dialing {
		h.dialing = true
		config := async.Dial_Config {
			host     = "127.0.0.1",
			port     = h.port,
			deadline = async.deadline_after(h.r, h.dial_timeout if h.dial_timeout > 0 else 5 * time.Second),
		}
		if error := async.dial_begin(&h.stream, &h.task, config); error != nil {
			h.error = error
			return .Done
		}
	}
	if !h.serving {
		if error := async.stream_drive(&h.stream); error != nil {
			h.error = error
			return h2c_abort(h)
		}
		error := async.dial_finish(&h.stream)
		if error == .Pending {
			return .Waiting if async.stream_wait(&h.stream, false, false, {}) == .Pending else .Yield
		}
		if error != nil {
			h.error = error
			return h2c_abort(h)
		}
		if begun := async.h2_client_begin(&h.client, &h.task, &h.stream, h.config); begun != nil {
			h.error = begun
			return h2c_abort(h)
		}
		h.serving = true
	}
	if !h.closed && h.step(h) {
		h.closed = true
		_ = async.h2_client_shutdown(&h.client, {})
	}

	return async.h2_client_resume(&h.client)
}

h2c_abort :: proc(h: ^H2C) -> async.Resume_Result {
	async.stream_abort(&h.stream)
	_ = async.stream_drive(&h.stream)
	if async.stream_quiescent(&h.stream) {
		return .Done
	}

	return .Waiting if async.stream_wait(&h.stream, false, false, {}) == .Pending else .Yield
}

h2c_cancel :: proc(data: rawptr) -> async.Resume_Result {
	h := cast(^H2C)data
	if h.serving {
		return async.h2_client_cancel(&h.client)
	}

	return h2c_abort(h)
}

// What h2_client_failure, h2_client_peer_code and h2_client_peer_debug (its
// length and first octets) say, or h2_exchange_failure,
// h2_exchange_peer_code and h2_exchange_not_processed.
H2C_Ended :: struct {
	failure:       async.Error,
	peer_code:     u32,
	// h2_client_sent_code: the code of the client's own GOAWAY.
	sent_code:     u32,
	not_processed: bool,
	debug_len:     int,
	debug_head:    [8]u8,
}

h2c_ended :: proc(c: ^async.H2_Client) -> H2C_Ended {
	ended := H2C_Ended {
		failure   = async.h2_client_failure(c),
		peer_code = async.h2_client_peer_code(c),
		sent_code = async.h2_client_sent_code(c),
	}
	debug := async.h2_client_peer_debug(c)
	ended.debug_len = len(debug)
	copy(ended.debug_head[:], debug)
	return ended
}

h2c_exchange_ended :: proc(x: ^async.H2_Exchange) -> H2C_Ended {
	return {
		failure = async.h2_exchange_failure(x),
		peer_code = async.h2_exchange_peer_code(x),
		not_processed = async.h2_exchange_not_processed(x),
	}
}

h2c_done :: proc(data: rawptr) {
	h := cast(^H2C)data
	h.retired = time.tick_now()
	if h.serving {
		h.final = h2c_ended(&h.client)
		async.h2_client_destroy(&h.client)
	}
	h.quiescent = async.stream_quiescent(&h.stream)
	if h.dialing {
		async.stream_destroy(&h.stream)
	}
	sync.post(&h.finished)
}

// Runs a client against port until its step finished and the connection
// retired. False when it did not retire in time (the task is then cancelled).
h2c_run :: proc(
	t: ^testing.T,
	r: ^async.Runtime,
	h: ^H2C,
	port: int,
	config: async.H2_Client_Config,
	step: H2C_Step,
	user: rawptr,
	timeout := 30 * time.Second,
) -> bool {
	h.r, h.port, h.config, h.step, h.user = r, port, config, step, user
	h.task = {
		data      = h,
		resume    = h2c_resume,
		on_cancel = h2c_cancel,
		on_done   = h2c_done,
	}
	assert(async.spawn(r, &h.task) == nil)
	if sync.sema_wait_with_timeout(&h.finished, timeout) {
		testing.expectf(t, h.error == nil, "the client ran: %v", h.error)
		testing.expect(t, h.quiescent, "the client's Stream was quiescent when it retired")
		return true
	}
	testing.expect(t, false, "the client retired in time")
	async.cancel(r, &h.task)
	_ = sync.sema_wait_with_timeout(&h.finished, 10 * time.Second)

	return false
}

// --- one exchange, driven from a step ---

H2C_Fetch :: struct {
	request:        http.Request,
	content_length: i64,
	// The request body, pushed in chunks, then request trailers.
	upload:         []u8,
	trailers:       []http.Header,
	// Stop reading after this many body bytes (zero reads everything).
	read_limit:     int,
	x:              async.H2_Exchange,
	uploaded:       int,
	begun:          bool,
	finished:       bool,
	headed:         bool,
	done:           bool,
	status:         int,
	coding:         async.Coding,
	body:           [dynamic]u8,
	headers:        [dynamic]http.Header,
	response_trail: [dynamic]http.Header,
	begin_error:    async.Error,
	// What h2_exchange_finish refused with, other than .Pending.
	finish_error:   async.Error,
	// What ended the read other than .Peer_Closed.
	error:          async.Error,
	failure:        async.Error,
	// What ended the exchange, a clean end (.Peer_Closed) included, and its
	// h2_exchange_failure then.
	end:            async.Error,
	end_failure:    H2C_Ended,
}

h2c_fetch_init :: proc(f: ^H2C_Fetch, method: http.Method, url: string) {
	f.request = {
		method = method,
		url    = url,
	}
	f.content_length = -1
	f.body = make([dynamic]u8, runtime.heap_allocator())
	f.headers = make([dynamic]http.Header, runtime.heap_allocator())
	f.response_trail = make([dynamic]http.Header, runtime.heap_allocator())
}

h2c_fetch_free :: proc(f: ^H2C_Fetch) {
	allocator := runtime.heap_allocator()
	for list in ([]^[dynamic]http.Header{&f.headers, &f.response_trail}) {
		for header in list^ {
			delete(header.name, allocator)
			delete(header.value, allocator)
		}
		delete(list^)
	}
	delete(f.body)
}

h2c_clone_headers :: proc(into: ^[dynamic]http.Header, headers: []http.Header) {
	allocator := runtime.heap_allocator()
	for header in headers {
		append(into, http.Header{strings.clone(header.name, allocator), strings.clone(header.value, allocator)})
	}
}

h2c_header :: proc(headers: []http.Header, name: string) -> string {
	for header in headers {
		if header.name == name {
			return header.value
		}
	}

	return ""
}

h2c_count :: proc(headers: []http.Header, name: string) -> int {
	count := 0
	for header in headers {
		if header.name == name {
			count += 1
		}
	}

	return count
}

// Ends the fetch: keeps what failed and destroys the exchange.
h2c_fetch_end :: proc(f: ^H2C_Fetch, error: async.Error) {
	f.end, f.end_failure = error, h2c_exchange_ended(&f.x)
	if error != .EOF {
		f.error = error
		f.failure = async.h2_exchange_failure(&f.x)
	}
	h2c_clone_headers(&f.response_trail, async.h2_exchange_trailers(&f.x))
	async.h2_exchange_destroy(&f.x)
	f.done = true
}

// One look at the fetch: begins it, pushes its body, reads its head and body.
// True once it is done.
h2c_fetch_step :: proc(h: ^H2C, f: ^H2C_Fetch) -> bool {
	if f.done {
		return true
	}
	if !f.begun {
		error := async.h2_exchange_begin(&h.client, &f.x, &f.request, f.content_length)
		if error == .Pending {
			return false
		}
		if error != nil {
			f.begin_error = error
			f.done = true
			return true
		}
		f.begun = true
	}
	for !f.finished {
		if f.uploaded < len(f.upload) {
			n, error := async.h2_exchange_write(&f.x, f.upload[f.uploaded:])
			f.uploaded += n
			if error != nil || n == 0 {
				break
			}
			continue
		}
		finished := async.h2_exchange_finish(&f.x, f.trailers)
		if finished == nil {
			f.finished = true
		} else if finished != .Pending {
			f.finish_error = finished
		}
		break
	}
	if !f.headed {
		response, error := async.h2_exchange_head(&f.x)
		if error == .Pending {
			return false
		}
		if error != nil {
			h2c_fetch_end(f, error)
			return true
		}
		f.headed = true
		f.status, f.coding = response.status, response.coding
		h2c_clone_headers(&f.headers, response.headers)
	}
	buffer: [8192]u8
	for f.read_limit == 0 || len(f.body) < f.read_limit {
		n, error := async.h2_exchange_read(&f.x, buffer[:])
		if n > 0 {
			append(&f.body, ..buffer[:n])
			continue
		}
		if error == .Pending {
			return false
		}
		h2c_fetch_end(f, error)
		return true
	}

	return false
}

// The bytes /stream and /cancel of the nghttp2 peer send: a..w repeating.
h2c_patterned :: proc(data: []u8) -> bool {
	for octet, index in data {
		if octet != u8('a' + index % 23) {
			return false
		}
	}

	return true
}

// --- the libnghttp2 peer ---

H2C_Peer :: struct {
	work:    string,
	process: os.Process,
	log:     string,
	port:    int,
	ok:      bool,
}

// Builds and starts the peer; ok is false when libnghttp2 is missing, and the
// test then skips with a warning, or fails under CI (interop_missing).
h2c_peer_start :: proc(t: ^testing.T, requests: int) -> (peer: H2C_Peer) {
	library, has_library := interop_library(t, .Nghttp2)
	if !has_library {
		return
	}
	work, made := os.make_directory_temp("", "async-h2-client-*", context.temp_allocator)
	if !testing.expect(t, made == nil, "work directory") {
		return
	}
	peer.work = work
	binary := strings.concatenate({work, "/peer"}, context.temp_allocator)
	peer.log = strings.concatenate({work, "/peer.log"}, context.temp_allocator)
	command := make([dynamic]string, context.temp_allocator)
	append(&command, "clang", "-std=c11", "-O2", #directory + "/../../integration/http/v2/peer_nghttp2.c")
	append(&command, ..library)
	append(&command, "-o", binary)
	exit, output, ran := h2e_execute(command[:])
	if !testing.expectf(t, ran && exit == 0, "building the nghttp2 peer: %s", output) {
		return
	}
	events, created := os.create(peer.log)
	if !testing.expect(t, created == nil, "peer log") {
		return
	}
	started: os.Error
	peer.process, started = os.process_start({command = {binary, "server", fmt.tprint(requests)}, stdout = events, stderr = os.stderr})
	os.close(events)
	if !testing.expectf(t, started == nil, "starting the peer: %v", started) {
		return
	}
	marker :: "\"address\":\"127.0.0.1:"
	for _ in 0 ..< 1500 {
		text := h2c_contents(peer.log)
		if at := strings.index(text, marker); at >= 0 {
			rest := text[at + len(marker):]
			if end := strings.index_byte(rest, '"'); end > 0 {
				port := 0
				for c in rest[:end] {
					port = port * 10 + int(c - '0')
				}
				peer.port, peer.ok = port, true
				return
			}
		}
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, false, "the peer never reported ready")
	_ = os.process_kill(peer.process)
	_, _ = os.process_wait(peer.process, 5 * time.Second)

	return
}

h2c_contents :: proc(path: string) -> string {
	data, err := os.read_entire_file_from_path(path, context.temp_allocator)
	if err != nil {
		return ""
	}

	return string(data)
}

// Waits for the peer to exit and returns its event log.
h2c_peer_finish :: proc(t: ^testing.T, peer: ^H2C_Peer) -> string {
	state, err := os.process_wait(peer.process, 30 * time.Second)
	if err != nil || !state.exited {
		_ = os.process_kill(peer.process)
		_, _ = os.process_wait(peer.process, 5 * time.Second)
		testing.expect(t, false, "the nghttp2 peer did not exit")
	} else {
		testing.expectf(t, state.exit_code == 0, "the nghttp2 peer exited with %d", state.exit_code)
	}
	events := h2c_contents(peer.log)
	os.remove_all(peer.work)

	return events
}

h2c_runtime :: proc(r: ^async.Runtime) {
	assert(async.init(r, {workers = 2, task_capacity = 16, io_capacity = 32}) == nil)
	assert(async.start(r) == nil)
}

// --- scenarios against the nghttp2 peer ---

H2C_Fetches :: struct {
	fetches: []H2C_Fetch,
	// Fetches from this index on begin once the earlier ones are done.
	later:   int,
}

// Runs every fetch; true once all are done.
h2c_fetches_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Fetches)h.user
	all := true
	for &f, i in s.fetches {
		if s.later > 0 && i >= s.later {
			for &earlier in s.fetches[:s.later] {
				if !earlier.done {
					return false
				}
			}
		}
		if !h2c_fetch_step(h, &f) {
			all = false
		}
	}

	return all
}

// Four GETs at once on one connection, of 1 byte to 300000 bytes (the last
// over the 256 KiB receive window): every body and its trailers arrive intact.
@(test)
h2_client_multiplexes_gets_against_nghttp2 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := h2c_peer_start(t, 0)
	if !peer.ok {
		return
	}
	r: async.Runtime
	h2c_runtime(&r)
	sizes := [4]int{1, 40000, 200000, 300000}
	fetches: [4]H2C_Fetch
	for &f, i in fetches {
		h2c_fetch_init(&f, .GET, fmt.tprintf("http://127.0.0.1:%d/stream?bytes=%d", peer.port, sizes[i]))
	}
	scenario := H2C_Fetches {
		fetches = fetches[:],
	}
	h := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, h, peer.port, {}, h2c_fetches_step, &scenario)
	end_runtime(t, &r)
	events := h2c_peer_finish(t, &peer)

	for &f, i in fetches {
		testing.expectf(t, f.done && f.begin_error == nil && f.error == nil, "fetch %d: %v %v %v", i, f.begin_error, f.error, f.failure)
		testing.expect_value(t, f.status, 200)
		testing.expectf(t, len(f.body) == sizes[i] && h2c_patterned(f.body[:]), "fetch %d: %d bytes", i, len(f.body))
		testing.expect_value(t, h2c_count(f.headers[:], "x-repeated"), 2)
		testing.expect_value(t, h2c_header(f.headers[:], "x-peer-method"), "GET")
		testing.expect_value(t, h2c_header(f.response_trail[:], "x-peer-trailer"), "done")
		testing.expect_value(t, h2c_header(f.response_trail[:], "x-peer-bytes"), fmt.tprint(sizes[i]))
		h2c_fetch_free(&f)
	}
	testing.expectf(t, strings.contains(events, "\"success\":true,\"requests\":4,\"closed\":4,\"resets\":0"), "peer: %s", events)
	free(h, runtime.heap_allocator())
}

// A POST whose 200000-byte body the client pushes in chunks, then request
// trailers; the peer echoes the body and reports the trailer it saw.
@(test)
h2_client_pushes_a_post_body_against_nghttp2 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := h2c_peer_start(t, 0)
	if !peer.ok {
		return
	}
	r: async.Runtime
	h2c_runtime(&r)
	upload := make([]u8, 200000, context.temp_allocator)
	for &c, i in upload {
		c = u8((i * 7 + 3) % 251)
	}
	fetches: [1]H2C_Fetch
	f := &fetches[0]
	h2c_fetch_init(f, .POST, fmt.tprintf("http://127.0.0.1:%d/echo", peer.port))
	f.request.headers = {{"Content-Type", "application/octet-stream"}}
	// Trailers follow a body of unknown length: one of a known length ends
	// with its last DATA frame.
	f.content_length = -1
	f.upload = upload
	f.trailers = {{"X-Native-Trailer", "pushed"}}
	scenario := H2C_Fetches {
		fetches = fetches[:],
	}
	h := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, h, peer.port, {}, h2c_fetches_step, &scenario)
	end_runtime(t, &r)
	events := h2c_peer_finish(t, &peer)

	testing.expectf(t, f.done && f.error == nil && f.begin_error == nil, "fetch: %v %v %v", f.begin_error, f.error, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expect_value(t, h2c_header(f.headers[:], "x-peer-method"), "POST")
	testing.expect_value(t, len(f.body), len(upload))
	testing.expect(t, string(f.body[:]) == string(upload), "the echoed body differs")
	testing.expect_value(t, h2c_header(f.response_trail[:], "x-seen-trailer"), "pushed")
	testing.expectf(t, strings.contains(events, "\"received\":200000,\"sent\":200000,\"error\":0"), "peer: %s", events)
	h2c_fetch_free(f)
	free(h, runtime.heap_allocator())
}

// A 3 MiB response, twelve times the receive window: credit returns as the
// caller reads, and the trailers follow the body.
@(test)
h2_client_reads_past_the_receive_window_against_nghttp2 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := h2c_peer_start(t, 0)
	if !peer.ok {
		return
	}
	r: async.Runtime
	h2c_runtime(&r)
	size :: 3 * mem.Megabyte
	fetches: [1]H2C_Fetch
	f := &fetches[0]
	h2c_fetch_init(f, .GET, fmt.tprintf("http://127.0.0.1:%d/stream?bytes=%d", peer.port, size))
	scenario := H2C_Fetches {
		fetches = fetches[:],
	}
	h := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, h, peer.port, {}, h2c_fetches_step, &scenario)
	end_runtime(t, &r)
	events := h2c_peer_finish(t, &peer)

	testing.expectf(t, f.done && f.error == nil, "fetch: %v %v", f.error, f.failure)
	testing.expectf(t, len(f.body) == size && h2c_patterned(f.body[:]), "%d bytes", len(f.body))
	testing.expect_value(t, h2c_header(f.response_trail[:], "x-peer-bytes"), fmt.tprint(size))
	testing.expectf(t, strings.contains(events, "\"success\":true,\"requests\":1"), "peer: %s", events)
	h2c_fetch_free(f)
	free(h, runtime.heap_allocator())
}

H2C_Cancel :: struct {
	big:       H2C_Fetch,
	after:     H2C_Fetch,
	cancelled: bool,
	read_err:  async.Error,
}

h2c_cancel_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Cancel)h.user
	if !s.cancelled {
		_ = h2c_fetch_step(h, &s.big)
		if len(s.big.body) < s.big.read_limit {
			return false
		}
		async.h2_exchange_cancel(&s.big.x)
		_, s.read_err = async.h2_exchange_read(&s.big.x, nil)
		async.h2_exchange_destroy(&s.big.x)
		s.cancelled = true
	}

	return h2c_fetch_step(h, &s.after)
}

// Cancelling an exchange mid-body resets its stream; the next request on the
// same connection completes.
@(test)
h2_client_cancels_mid_body_against_nghttp2 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := h2c_peer_start(t, 0)
	if !peer.ok {
		return
	}
	r: async.Runtime
	h2c_runtime(&r)
	s: H2C_Cancel
	h2c_fetch_init(&s.big, .GET, fmt.tprintf("http://127.0.0.1:%d/cancel?bytes=%d", peer.port, 4 * mem.Megabyte))
	s.big.read_limit = 65536
	h2c_fetch_init(&s.after, .GET, fmt.tprintf("http://127.0.0.1:%d/stream?bytes=1000", peer.port))
	h := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, h, peer.port, {}, h2c_cancel_step, &s)
	end_runtime(t, &r)
	events := h2c_peer_finish(t, &peer)

	testing.expect(t, s.cancelled, "the big response was cancelled")
	testing.expectf(t, len(s.big.body) >= 65536 && len(s.big.body) < 4 * mem.Megabyte, "%d bytes before the cancel", len(s.big.body))
	testing.expect_value(t, s.read_err, .Host_Cancelled)
	testing.expectf(t, s.after.done && s.after.error == nil, "the later request: %v", s.after.error)
	testing.expectf(t, len(s.after.body) == 1000 && h2c_patterned(s.after.body[:]), "%d bytes", len(s.after.body))
	testing.expectf(t, strings.contains(events, "\"success\":true,\"requests\":2,\"closed\":2,\"resets\":1"), "peer: %s", events)
	h2c_fetch_free(&s.big)
	h2c_fetch_free(&s.after)
	free(h, runtime.heap_allocator())
}

H2C_Goaway :: struct {
	fetches:  [2]H2C_Fetch,
	refused:  async.Error,
	can_open: bool,
	tried:    bool,
	x:        async.H2_Exchange,
}

h2c_goaway_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Goaway)h.user
	done := true
	for &f in s.fetches {
		if !h2c_fetch_step(h, &f) {
			done = false
		}
	}
	if !done {
		return false
	}
	if !s.tried {
		s.tried = true
		s.can_open = async.h2_client_can_open(&h.client)
		request := http.Request {
			method = .GET,
			url    = fmt.tprintf("http://127.0.0.1:%d/stream?bytes=1", h.port),
		}
		s.refused = async.h2_exchange_begin(&h.client, &s.x, &request)
		if s.refused == nil {
			async.h2_exchange_destroy(&s.x)
		}
	}

	return true
}

// The peer sends GOAWAY when its second request arrives: both requests still
// complete, the client opens nothing more and the connection closes by itself.
@(test)
h2_client_honours_goaway_against_nghttp2 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := h2c_peer_start(t, 2)
	if !peer.ok {
		return
	}
	r: async.Runtime
	h2c_runtime(&r)
	s: H2C_Goaway
	for &f in s.fetches {
		h2c_fetch_init(&f, .GET, fmt.tprintf("http://127.0.0.1:%d/stream?bytes=5000", peer.port))
	}
	h := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, h, peer.port, {}, h2c_goaway_step, &s)
	end_runtime(t, &r)
	events := h2c_peer_finish(t, &peer)

	for &f, i in s.fetches {
		testing.expectf(t, f.done && f.error == nil, "fetch %d: %v %v", i, f.error, f.failure)
		testing.expect_value(t, len(f.body), 5000)
		h2c_fetch_free(&f)
	}
	testing.expect(t, !s.can_open, "no exchange can open after GOAWAY")
	testing.expect_value(t, s.refused, .EOF)
	testing.expectf(t, strings.contains(events, "\"requests\":2,\"closed\":2,\"resets\":0,\"goaway\":true"), "peer: %s", events)
	free(h, runtime.heap_allocator())
}

H2C_Unread :: struct {
	idle:   H2C_Fetch,
	read:   H2C_Fetch,
	begun:  bool,
	// Resumes once the read exchange completed.
	at_end: int,
}

h2c_unread_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Unread)h.user
	if !s.begun {
		if async.h2_exchange_begin(&h.client, &s.idle.x, &s.idle.request) != nil {
			return false
		}
		s.begun = true
	}
	if !h2c_fetch_step(h, &s.read) {
		return false
	}
	if s.at_end == 0 {
		s.at_end = h.resumes
	}
	response: async.H2_Response
	response, s.idle.error = async.h2_exchange_head(&s.idle.x)
	s.idle.status = response.status
	async.h2_exchange_destroy(&s.idle.x)

	return true
}

// Two exchanges, one never read: the other completes on the same connection.
@(test)
h2_client_completes_beside_an_unread_exchange :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := h2c_peer_start(t, 0)
	if !peer.ok {
		return
	}
	r: async.Runtime
	h2c_runtime(&r)
	s: H2C_Unread
	h2c_fetch_init(&s.idle, .GET, fmt.tprintf("http://127.0.0.1:%d/stream?bytes=100000", peer.port))
	h2c_fetch_init(&s.read, .GET, fmt.tprintf("http://127.0.0.1:%d/stream?bytes=300000", peer.port))
	h := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, h, peer.port, {}, h2c_unread_step, &s)
	end_runtime(t, &r)
	events := h2c_peer_finish(t, &peer)

	testing.expectf(t, s.read.done && s.read.error == nil, "the read exchange: %v %v", s.read.error, s.read.failure)
	testing.expectf(t, len(s.read.body) == 300000 && h2c_patterned(s.read.body[:]), "%d bytes", len(s.read.body))
	testing.expect_value(t, s.idle.status, 200)
	testing.expectf(t, strings.contains(events, "\"success\":true,\"requests\":2"), "peer: %s", events)
	h2c_fetch_free(&s.idle)
	h2c_fetch_free(&s.read)
	free(h, runtime.heap_allocator())
}

// --- the plan 021 server in the same process ---

H2C_Local :: struct {
	fetches:  [3]H2C_Fetch,
	x:        async.H2_Exchange,
	tunnel:   async.H2_Tunnel,
	opened:   bool,
	status:   int,
	open_err: async.Error,
	wrote:    bool,
	echoed:   [dynamic]u8,
	finished: bool,
	ended:    bool,
	done:     bool,
	refused:  H2C_Refused,
}

// A tunnel the server answers with 404: the tunnel closes, the body is read
// from the exchange.
H2C_Refused :: struct {
	x:          async.H2_Exchange,
	tunnel:     async.H2_Tunnel,
	opened:     bool,
	status:     int,
	tunnel_err: async.Error,
	read_err:   async.Error,
	error:      async.Error,
	done:       bool,
}

h2c_local_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Local)h.user
	fetched := true
	for &f in s.fetches {
		if !h2c_fetch_step(h, &f) {
			fetched = false
		}
	}
	if !s.done {
		h2c_tunnel_step(h, s)
	}
	if !s.refused.done {
		h2c_refused_step(h, &s.refused)
	}

	return fetched && s.done && s.refused.done
}

h2c_refused_step :: proc(h: ^H2C, s: ^H2C_Refused) {
	if !s.opened {
		error := async.h2_tunnel_open(&h.client, &s.x, "localhost", "/nowhere", "websocket", nil, &s.tunnel)
		if error == .Pending {
			return
		}
		if error != nil {
			s.error = error
			s.done = true
			return
		}
		s.opened = true
	}
	if s.status == 0 {
		response, error := async.h2_exchange_head(&s.x)
		if error == .Pending {
			return
		}
		if error != nil {
			s.error = error
			async.h2_exchange_destroy(&s.x)
			s.done = true
			return
		}
		s.status = response.status
		buffer: [8]u8
		_, s.tunnel_err = async.h2_tunnel_read(&s.tunnel, buffer[:])
	}
	buffer: [64]u8
	n, error := async.h2_exchange_read(&s.x, buffer[:])
	if n > 0 || error == .Pending {
		return
	}
	s.read_err = error
	async.h2_exchange_destroy(&s.x)
	s.done = true
}

h2c_tunnel_step :: proc(h: ^H2C, s: ^H2C_Local) {
	if !s.opened {
		error := async.h2_tunnel_open(&h.client, &s.x, "localhost", "/direct", "websocket", nil, &s.tunnel)
		if error == .Pending {
			return
		}
		if error != nil {
			s.open_err = error
			s.done = true
			return
		}
		s.opened = true
	}
	if s.status == 0 {
		response, error := async.h2_exchange_head(&s.x)
		if error == .Pending {
			return
		}
		if error != nil {
			s.open_err = error
			async.h2_exchange_destroy(&s.x)
			s.done = true
			return
		}
		s.status = response.status
	}
	if !s.wrote {
		n, error := async.h2_tunnel_write(&s.tunnel, transmute([]u8)string("hello"))
		if error != nil || n == 0 {
			return
		}
		s.wrote = true
	}
	buffer: [64]u8
	for {
		n, error := async.h2_tunnel_read(&s.tunnel, buffer[:])
		if n > 0 {
			append(&s.echoed, ..buffer[:n])
			continue
		}
		if error == .EOF {
			s.ended = true
		} else if error != .Pending {
			s.open_err = error
			async.h2_exchange_destroy(&s.x)
			s.done = true
			return
		}
		break
	}
	if len(s.echoed) >= len("echo:hello") && !s.finished {
		if async.h2_tunnel_finish(&s.tunnel) == nil {
			s.finished = true
		}
	}
	if s.ended {
		async.h2_exchange_destroy(&s.x)
		s.done = true
	}
}

// The client facade against the server facade, in one runtime: a GET, a
// pushed POST echoed back, a 1 MiB body, an RFC 8441 tunnel both ways and one
// the server refuses with 404.
@(test)
h2_client_talks_to_the_server_facade :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {enable_connect_protocol = true})
	upload := make([]u8, H2E_UPLOAD, context.temp_allocator)
	for &c, i in upload {
		c = u8((i * 13 + 5) % 251)
	}
	s: H2C_Local
	s.echoed = make([dynamic]u8, runtime.heap_allocator())
	h2c_fetch_init(&s.fetches[0], .GET, fmt.tprintf("http://127.0.0.1:%d/hello", app.port))
	h2c_fetch_init(&s.fetches[1], .POST, fmt.tprintf("http://127.0.0.1:%d/echo", app.port))
	s.fetches[1].upload = upload
	h2c_fetch_init(&s.fetches[2], .GET, fmt.tprintf("http://127.0.0.1:%d/big", app.port))
	client := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, client, app.port, {}, h2c_local_step, &s)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	hello, echo, big := &s.fetches[0], &s.fetches[1], &s.fetches[2]
	for &f, i in s.fetches {
		testing.expectf(t, f.done && f.error == nil && f.status == 200, "fetch %d: %d %v %v", i, f.status, f.error, f.failure)
	}
	testing.expect_value(t, string(hello.body[:]), "hello\n")
	testing.expect_value(t, h2c_header(hello.headers[:], "content-length"), "6")
	testing.expect(t, string(echo.body[:]) == string(upload), "the POST body came back unchanged")
	same := len(big.body) == H2E_BIG
	for c, i in big.body {
		if !same {
			break
		}
		same = c == h2e_byte(i)
	}
	testing.expectf(t, same, "the 1 MiB body arrived intact (%d bytes)", len(big.body))
	testing.expectf(t, s.open_err == nil, "tunnel: %v", s.open_err)
	testing.expect_value(t, s.status, 200)
	testing.expect_value(t, string(s.echoed[:]), "echo:hello")
	testing.expect(t, s.finished && s.ended, "the tunnel ended both ways")
	testing.expectf(t, s.refused.error == nil, "refused tunnel: %v", s.refused.error)
	testing.expect_value(t, s.refused.status, 404)
	testing.expect_value(t, s.refused.tunnel_err, .Handle_Closed)
	testing.expect_value(t, s.refused.read_err, .EOF)
	testing.expect_value(t, app.final[0].streams_total, 5)
	for &f in s.fetches {
		h2c_fetch_free(&f)
	}
	delete(s.echoed)
	free(client, runtime.heap_allocator())
}

// An allocator that refuses one allocation, once, and passes everything else
// to the heap. The allocation is named by its site, not its size alone: the
// procedure that asks for it (the caller location new passes on) and the
// size. Another allocation of the same size elsewhere (an engine's stream
// table once matched H2_Tunnel_State's) is not refused in its place.
H2C_Refuse_Once :: struct {
	procedure: string,
	size:      int,
	refusals:  int,
}

h2c_refuse_once :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^H2C_Refuse_Once)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		if size == state.size && loc.procedure == state.procedure && state.refusals > 0 {
			state.refusals -= 1
			return nil, .Out_Of_Memory
		}
	}
	heap := runtime.heap_allocator()

	return heap.procedure(heap.data, mode, size, alignment, old_memory, old_size, loc)
}

H2C_Tunnel_Oom :: struct {
	x:         async.H2_Exchange,
	tunnel:    async.H2_Tunnel,
	attempted: bool,
	first:     async.Error,
	begun:     bool,
	failure:   async.Error,
	refused:   H2C_Refused,
}

h2c_tunnel_oom_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Tunnel_Oom)h.user
	if !s.attempted {
		s.first = async.h2_tunnel_open(&h.client, &s.x, "localhost", "/nowhere", "websocket", nil, &s.tunnel)
		if s.first == .Pending {
			return false
		}
		s.attempted = true
		s.begun = s.x._self == &s.x
		s.failure = async.h2_exchange_failure(&s.x)
		async.h2_exchange_destroy(&s.x)
	}
	if !s.refused.done {
		h2c_refused_step(h, &s.refused)
	}

	return s.refused.done
}

// An h2_tunnel_open that fails after its stream opened (the tunnel state
// cannot be allocated) leaves the exchange not begun with its reason kept, so
// the caller's exchange is not registered on the client. Before, it stayed
// begun and registered, a dangling pointer once the caller freed it. The same
// client then opens a tunnel.
@(test)
h2_tunnel_open_that_fails_after_its_stream_opened_releases_the_exchange :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {enable_connect_protocol = true})
	refuse := H2C_Refuse_Once {
		procedure = "h2_tunnel_create",
		size      = size_of(async.H2_Tunnel_State),
		refusals  = 1,
	}
	s: H2C_Tunnel_Oom
	client := new(H2C, runtime.heap_allocator())
	config := async.H2_Client_Config {
		allocator = {procedure = h2c_refuse_once, data = &refuse},
	}
	h2c_run(t, &r, client, app.port, config, h2c_tunnel_oom_step, &s)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	testing.expect_value(t, s.first, mem.Allocator_Error.Out_Of_Memory)
	testing.expect(t, !s.begun, "the failed open left the exchange not begun")
	testing.expect_value(t, s.failure, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, refuse.refusals, 0)
	testing.expectf(t, s.refused.error == nil, "the next tunnel: %v", s.refused.error)
	testing.expect_value(t, s.refused.status, 404)
	free(client, runtime.heap_allocator())
}

// --- waits that must not spin ---

H2C_Slow :: struct {
	fetch:     H2C_Fetch,
	// The client's resumes when the request went out and when its head came.
	begun_at:  int,
	headed_at: int,
}

h2c_slow_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Slow)h.user
	done := h2c_fetch_step(h, &s.fetch)
	if s.fetch.begun && s.begun_at == 0 {
		s.begun_at = h.resumes
	}
	if s.fetch.headed && s.headed_at == 0 {
		s.headed_at = h.resumes
	}

	return done
}

// One open stream whose answer takes 200 ms (the server's handler waits on a
// Deferred): neither the server's connection nor the client's yields its way
// through the wait. Before the driver counted only real progress, both
// resumed thousands of times.
@(test)
h2_facades_sleep_while_a_stream_waits :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	s: H2C_Slow
	h2c_fetch_init(&s.fetch, .GET, fmt.tprintf("http://127.0.0.1:%d/slow", app.port))
	client := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, client, app.port, {}, h2c_slow_step, &s)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	f := &s.fetch
	testing.expectf(t, f.done && f.error == nil && f.status == 200, "fetch: %d %v %v", f.status, f.error, f.failure)
	testing.expect_value(t, string(f.body[:]), "slow\n")
	waited := s.headed_at - s.begun_at
	log.infof("one HTTP/2 stream waiting 200 ms: %d server resumes, %d client resumes", app.slow_resumes, waited)
	testing.expectf(t, app.slow_resumes >= 0 && app.slow_resumes < 20, "%d server resumes while the handler waited", app.slow_resumes)
	testing.expectf(t, s.headed_at > 0 && waited < 20, "%d client resumes while the stream waited", waited)
	h2c_fetch_free(f)
	free(client, runtime.heap_allocator())
}

H2C_Lone :: struct {
	local:   H2C_Local,
	started: time.Tick,
	took:    time.Duration,
}

h2c_lone_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Lone)h.user
	if s.started == {} {
		s.started = time.tick_now()
	}
	h2c_tunnel_step(h, &s.local)
	if s.local.done && s.took == 0 {
		s.took = time.tick_since(s.started)
	}

	return s.local.done
}

// A tunnel opened on the first resume, before the server's SETTINGS, is the
// client's only work: h2_tunnel_open returns .Pending, and the client yields
// once the SETTINGS arrive, so the caller retries at once instead of waiting
// for a timeout. A client that does not yield sleeps until a timeout ends
// the wait: the server's idle timeout, which closes the connection and
// fails the tunnel (.EOF), or its dial's deadline, a minute here. The bound,
// half that minute, is a hang guard, no speed bound on a client that
// retries at once.
@(test)
h2_client_retries_a_tunnel_once_settings_arrive :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {enable_connect_protocol = true})
	s: H2C_Lone
	s.local.echoed = make([dynamic]u8, runtime.heap_allocator())
	client := new(H2C, runtime.heap_allocator())
	client.dial_timeout = time.Minute
	h2c_run(t, &r, client, app.port, {}, h2c_lone_step, &s, 45 * time.Second)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	testing.expectf(t, s.local.done && s.local.open_err == nil, "tunnel: %v", s.local.open_err)
	testing.expect_value(t, s.local.status, 200)
	testing.expect_value(t, string(s.local.echoed[:]), "echo:hello")
	log.infof("a lone tunnel opened before SETTINGS completed in %v", s.took)
	testing.expectf(t, s.local.done && s.took < client.dial_timeout / 2, "the tunnel completed in %v", s.took)
	delete(s.local.echoed)
	free(client, runtime.heap_allocator())
}

// --- a gzip response, decoded ---

H2C_GZIP_BYTES :: 100000
// A Brotli body whose stream declares the largest window, 24 bits, and the
// text it decodes to.
WIDE_BROTLI :: #load("../../testdata/compress/brotli/text.q5.w24.br")
WIDE_BROTLI_TEXT :: #load("../../testdata/compress/brotli/text.bin", string)

// A one-connection server of this file: /gzip answers with a gzip body and
// records the request's accept-encoding; /gzip-short leaves out the body's
// last four octets (ISIZE) and /gzip-corrupt flips an octet of its CRC32,
// each within its content-length; /br-wide answers WIDE_BROTLI as br.
H2C_Server :: struct {
	task:     async.Task,
	socket:   async.Socket,
	stream:   async.Stream,
	server:   async.H2_Server,
	begun:    bool,
	serving:  bool,
	accept:   [64]u8,
	accepted: int,
	// When the task retired (on_done).
	retired:  time.Tick,
	done:     sync.Sema,
}

H2C_Server_Request :: struct {
	x:         async.Exchange_Body,
	allocator: mem.Allocator,
	responded: bool,
	sent:      bool,
}

h2c_server_resume :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^H2C_Server)data
	if !s.begun {
		s.begun = true
		if async.accept_tcp(&s.stream, &s.task, s.socket, {}) != nil {
			_ = async.close(s.socket)
			return .Done
		}
		if async.h2_server_begin(&s.server, &s.task, &s.stream, {}, h2c_server_handler, s) != nil {
			async.stream_abort(&s.stream)
			return .Done
		}
		s.serving = true
	}

	return async.h2_server_resume(&s.server)
}

h2c_server_cancel :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^H2C_Server)data
	if s.serving {
		return async.h2_server_cancel(&s.server)
	}

	return .Done
}

h2c_server_done :: proc(data: rawptr) {
	s := cast(^H2C_Server)data
	s.retired = time.tick_now()
	if s.serving {
		async.h2_server_destroy(&s.server)
	}
	if s.begun {
		async.stream_destroy(&s.stream)
	}
	sync.post(&s.done)
}

h2c_gzip_source :: proc() -> []u8 {
	source := make([]u8, H2C_GZIP_BYTES, runtime.heap_allocator())
	for &c, i in source {
		c = u8('a' + (i / 7) % 23)
	}

	return source
}

h2c_server_handler :: proc(server: ^async.H2_Server, request: ^async.H2_Request, user: rawptr) -> async.Resume_Result {
	s := cast(^H2C_Server)user
	q := cast(^H2C_Server_Request)request.user
	if q == nil {
		q = new(H2C_Server_Request, request.allocator)
		q.allocator = request.allocator
		request.user = q
		for header in request.headers {
			if header.name == "accept-encoding" {
				s.accepted = copy(s.accept[:], header.value)
			}
		}
	}
	if request.closed {
		async.exchange_destroy(&q.x)
		free(q, q.allocator)
		request.user = nil
		return .Done
	}
	if !q.responded {
		source := h2c_gzip_source()
		defer delete(source, runtime.heap_allocator())
		encoded, _ := async.coding_encode_smaller(.Gzip, source, q.allocator)
		method := http.Method.HEAD if request.method == "HEAD" else .GET
		if encoded == nil || async.exchange_init(&q.x, method, {}, q.allocator) != nil {
			return .Done
		}
		body := encoded
		status := 200
		switch request.path {
		case "/gzip-short":
			body = encoded[:len(encoded) - 4]
		case "/gzip-corrupt":
			encoded[len(encoded) - 8] ~= 0xff
		case "/gzip-empty":
			body = encoded[:0]
		case "/gzip-partial":
			// A range of the coded representation.
			status, body = 206, encoded[:len(encoded) / 2]
		}
		headers := []http.Header{{"Content-Encoding", "gzip"}, {"Content-Type", "text/plain"}}
		if request.path == "/br-wide" {
			body = WIDE_BROTLI
			headers = []http.Header{{"Content-Encoding", "br"}, {"Content-Type", "text/plain"}}
		}
		if request.path == "/gzip-two" {
			// Two fields, one coding each: stacked codings.
			headers = []http.Header{{"Content-Encoding", "gzip"}, {"Content-Encoding", "gzip"}}
		}
		if async.exchange_respond(&q.x, {status = status, headers = headers, content_length = i64(len(body))}) != nil {
			delete(encoded, q.allocator)
			return .Done
		}
		if method != .HEAD && len(body) > 0 {
			chunk, error := owned.copy_bounded(body, len(body), q.allocator)
			if error != nil || async.exchange_submit(&q.x, &chunk) != .Accepted {
				owned.destroy(&chunk)
				delete(encoded, q.allocator)
				return .Done
			}
		}
		delete(encoded, q.allocator)
		_ = async.exchange_finish(&q.x)
		if async.h2_respond(server, request.id, &q.x) != nil {
			return .Done
		}
		q.responded = true
	}

	return .Waiting
}

// Fetches /gzip with config from the file's one-connection server; f holds
// what the fetch saw, and the result is the request's accept-encoding. gap,
// when given, receives how long the server retired after the client did.
h2c_gzip_fetch :: proc(
	t: ^testing.T,
	config: async.H2_Client_Config,
	f: ^H2C_Fetch,
	gap: ^time.Duration = nil,
	path := "/gzip",
	method := http.Method.GET,
	headers: []http.Header = nil,
) -> string {
	r: async.Runtime
	h2c_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	fetches := []H2C_Fetch{f^}
	h2c_fetch_init(&fetches[0], method, fmt.tprintf("http://127.0.0.1:%d%s", port, path))
	fetches[0].request.headers = headers
	scenario := H2C_Fetches {
		fetches = fetches,
	}
	client := new(H2C, runtime.heap_allocator())
	defer free(client, runtime.heap_allocator())
	client.r, client.port, client.config, client.step, client.user = &r, port, config, h2c_fetches_step, &scenario
	client.task = {
		data      = client,
		resume    = h2c_resume,
		on_cancel = h2c_cancel,
		on_done   = h2c_done,
	}
	assert(async.spawn(&r, &client.task) == nil)

	socket, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	server := new(H2C_Server, runtime.heap_allocator())
	defer free(server, runtime.heap_allocator())
	server.task = {
		data      = server,
		resume    = h2c_server_resume,
		on_cancel = h2c_server_cancel,
		on_done   = h2c_server_done,
	}
	assert(async.register(&r, &server.task) == nil)
	adopted: async.Runtime_Error
	server.socket, adopted = async.adopt(&r, &server.task, socket)
	assert(adopted == nil)
	assert(async.wake(&r, &server.task))

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 30 * time.Second), "the client retired")
	testing.expect(t, sync.sema_wait_with_timeout(&server.done, 30 * time.Second), "the server retired")
	end_runtime(t, &r)
	testing.expectf(t, client.error == nil, "the client ran: %v", client.error)
	f^ = fetches[0]
	if gap != nil {
		gap^ = max(time.tick_diff(client.retired, server.retired), 0)
	}

	return fmt.tprint(string(server.accept[:server.accepted]))
}

// The closing bound of the HTTP/2 facades: how long a server connection
// outlives a client that sent its GOAWAY and closed. The server reads the
// client's end at once (well under a millisecond on loopback); 50 ms on the
// median leaves room for a loaded CI host and is far below the 200-300 ms a
// timer-bound close would take, and no single run may come near the close
// timeout (5 s), which is what a server waiting on its GOAWAY PING barrier for
// a peer that left would show.
H2_CLOSE_MEDIAN :: 50 * time.Millisecond
H2_CLOSE_MAX :: time.Second

h2_expect_close_gaps :: proc(t: ^testing.T, label: string, gaps: []time.Duration) {
	sorted := slice.clone(gaps, context.temp_allocator)
	slice.sort(sorted)
	median := sorted[len(sorted) / 2]
	worst := sorted[len(sorted) - 1]
	log.infof("%s: server retired after the client: min %v, median %v, max %v", label, sorted[0], median, worst)
	testing.expectf(t, median <= H2_CLOSE_MEDIAN, "%s: median %v after the client closed", label, median)
	testing.expectf(t, worst <= H2_CLOSE_MAX, "%s: one server retired %v after the client closed", label, worst)
}

// A plain HTTP/2 request, then h2_client_shutdown: the client sends GOAWAY and
// closes, and the server connection retires promptly, twenty times over.
@(test)
h2_server_retires_promptly_after_the_client_closes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	gaps: [20]time.Duration
	for &gap in gaps {
		f: H2C_Fetch
		_ = h2c_gzip_fetch(t, {decode = {.Gzip}}, &f, &gap)
		testing.expect_value(t, f.status, 200)
		h2c_fetch_free(&f)
	}
	h2_expect_close_gaps(t, "HTTP/2 request", gaps[:])
}

// max_decoded_bytes bounds the decoded body apart from the encoded one: a
// gzip body far under max_response_body_bytes that decodes past
// max_decoded_bytes fails the read with .Capacity and Decoded_Limit.
@(test)
h2_client_bounds_the_decoded_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	f: H2C_Fetch
	_ = h2c_gzip_fetch(t, {decode = {.Gzip}, max_decoded_bytes = 1000}, &f)
	testing.expect(t, f.done, "the fetch ended")
	testing.expect_value(t, f.status, 200)
	testing.expect_value(t, f.error, .Capacity)
	testing.expect_value(t, f.failure, async.Coding_Decode_Error.Decoded_Limit)
	testing.expect(t, len(f.body) <= 1000, "no more than max_decoded_bytes was read")
	h2c_fetch_free(&f)
}

// A gzip body cut short of its trailer fails the read with .Truncated, one
// whose CRC32 does not match with .Checksum_Mismatch (RFC 1952 section
// 2.3.1); a HEAD of the coded resource reads no body and no error (RFC 9110
// section 9.3.2).
@(test)
h2_client_gzip_failures_and_head :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	rows := []struct {
		path:  string,
		cause: async.Coding_Decode_Error,
	} {
		{"/gzip-short", .Truncated},
		{"/gzip-corrupt", .Checksum_Mismatch},
	}
	for row in rows {
		f: H2C_Fetch
		_ = h2c_gzip_fetch(t, {decode = {.Gzip}}, &f, nil, row.path)
		testing.expectf(t, f.done && f.status == 200 && f.coding == .Gzip, "%s: status %d, coding %v", row.path, f.status, f.coding)
		testing.expectf(t, f.error != nil, "%s: the read failed", row.path)
		testing.expectf(t, f.failure == row.cause, "%s: failure %v", row.path, f.failure)
		h2c_fetch_free(&f)
	}

	f: H2C_Fetch
	_ = h2c_gzip_fetch(t, {decode = {.Gzip}}, &f, nil, "/gzip", .HEAD)
	testing.expectf(t, f.done && f.status == 200, "HEAD: status %d", f.status)
	testing.expectf(t, f.error == nil, "HEAD: %v %v", f.error, f.failure)
	testing.expect_value(t, len(f.body), 0)
	testing.expect_value(t, f.coding, async.Coding.Identity)
	h2c_fetch_free(&f)
}

// A response may declare the largest Brotli window, 24 bits, which
// Body_Decoder refuses at its default: the client takes it
// (BODY_DECODER_MAX_BROTLI_WINDOW).
@(test)
h2_client_decodes_a_brotli_body_of_the_largest_window :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	f: H2C_Fetch
	_ = h2c_gzip_fetch(t, {decode = {.Brotli}}, &f, nil, "/br-wide")
	testing.expectf(t, f.done && f.status == 200 && f.coding == .Brotli, "status %d, coding %v", f.status, f.coding)
	testing.expectf(t, f.error == nil, "%v %v", f.error, f.failure)
	testing.expect(t, string(f.body[:]) == WIDE_BROTLI_TEXT, "the body decodes to its text")
	h2c_fetch_free(&f)
}

// D2-10: Content-Encoding on a body with no octets is an empty body, as Go
// reads it.
@(test)
h2_client_reads_an_empty_coded_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	f: H2C_Fetch
	_ = h2c_gzip_fetch(t, {decode = {.Gzip}}, &f, nil, "/gzip-empty")
	testing.expectf(t, f.done && f.status == 200 && f.coding == .Gzip, "status %d, coding %v", f.status, f.coding)
	testing.expectf(t, f.error == nil, "%v %v", f.error, f.failure)
	testing.expect_value(t, len(f.body), 0)
	h2c_fetch_free(&f)
}

// D2-42: a caller's own accept-encoding goes out as given and turns decoding
// off for the request, as in Go; codings stacked over two content-encoding
// fields pass through undecoded, as over HTTP/1.1.
@(test)
h2_client_caller_accept_encoding_and_stacked_codings_pass_through :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	f: H2C_Fetch
	accept := h2c_gzip_fetch(t, {decode = {.Gzip}}, &f, nil, "/gzip", .GET, {{"accept-encoding", "br"}})
	testing.expect_value(t, accept, "br")
	testing.expectf(t, f.done && f.status == 200 && f.coding == .Identity, "status %d, coding %v", f.status, f.coding)
	testing.expectf(t, f.error == nil && len(f.body) > 2 && f.body[0] == 0x1f && f.body[1] == 0x8b, "%v: %d bytes as sent", f.error, len(f.body))
	h2c_fetch_free(&f)

	g: H2C_Fetch
	_ = h2c_gzip_fetch(t, {decode = {.Gzip}}, &g, nil, "/gzip-two")
	testing.expectf(t, g.done && g.status == 200 && g.coding == .Identity, "status %d, coding %v", g.status, g.coding)
	testing.expectf(t, g.error == nil && len(g.body) > 2 && g.body[0] == 0x1f && g.body[1] == 0x8b, "%v: %d bytes as sent", g.error, len(g.body))
	h2c_fetch_free(&g)
}

// D2-11: a Range request offers identity alone, as the HTTP/1.1 encoder
// does, and a 206 passes through undecoded: a range of a coded
// representation cannot be decoded alone.
@(test)
h2_client_range_offers_no_coding_and_206_passes_through :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	f: H2C_Fetch
	accept := h2c_gzip_fetch(t, {decode = {.Gzip}}, &f, nil, "/gzip-partial", .GET, {{"range", "bytes=0-49999"}})
	testing.expect_value(t, accept, "identity")
	testing.expectf(t, f.done && f.status == 206 && f.coding == .Identity, "status %d, coding %v", f.status, f.coding)
	testing.expectf(t, f.error == nil && len(f.body) > 2 && f.body[0] == 0x1f && f.body[1] == 0x8b, "%v: %d bytes as sent", f.error, len(f.body))
	h2c_fetch_free(&f)
}

// The client advertises accept-encoding from its decode set and decodes a
// gzip response in h2_exchange_read.
@(test)
h2_client_decodes_a_gzip_response :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2c_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	fetches: [1]H2C_Fetch
	f := &fetches[0]
	h2c_fetch_init(f, .GET, fmt.tprintf("http://127.0.0.1:%d/gzip", port))
	scenario := H2C_Fetches {
		fetches = fetches[:],
	}
	client := new(H2C, runtime.heap_allocator())
	client.r, client.port, client.config, client.step, client.user = &r, port, {decode = {.Gzip}}, h2c_fetches_step, &scenario
	client.task = {
		data      = client,
		resume    = h2c_resume,
		on_cancel = h2c_cancel,
		on_done   = h2c_done,
	}
	assert(async.spawn(&r, &client.task) == nil)

	socket, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	server := new(H2C_Server, runtime.heap_allocator())
	server.task = {
		data      = server,
		resume    = h2c_server_resume,
		on_cancel = h2c_server_cancel,
		on_done   = h2c_server_done,
	}
	assert(async.register(&r, &server.task) == nil)
	adopted: async.Runtime_Error
	server.socket, adopted = async.adopt(&r, &server.task, socket)
	assert(adopted == nil)
	assert(async.wake(&r, &server.task))

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 30 * time.Second), "the client retired")
	testing.expect(t, sync.sema_wait_with_timeout(&server.done, 30 * time.Second), "the server retired")
	end_runtime(t, &r)

	source := h2c_gzip_source()
	defer delete(source, runtime.heap_allocator())
	testing.expectf(t, client.error == nil, "the client ran: %v", client.error)
	testing.expectf(t, f.done && f.error == nil, "fetch: %v %v", f.error, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expect_value(t, f.coding, async.Coding.Gzip)
	testing.expect_value(t, len(f.body), H2C_GZIP_BYTES)
	testing.expect(t, string(f.body[:]) == string(source), "the decoded body is the source")
	testing.expect_value(t, string(server.accept[:server.accepted]), "gzip")
	h2c_fetch_free(f)
	free(client, runtime.heap_allocator())
	free(server, runtime.heap_allocator())
}

// --- a raw peer that ends the connection ---

H2C_Raw_Mode :: enum {
	// Send SETTINGS, wait for the request, answer GOAWAY with code (last
	// stream 0: the request was not processed).
	Goaway,
	// Send SETTINGS, wait for the request, close the TCP connection.
	Close,
	// As Goaway, but acknowledge the client's SETTINGS, ignore its PINGs and
	// never close: the connection ends only when the client closes it.
	Goaway_Linger,
	// Acknowledge SETTINGS, send GOAWAY (NO_ERROR, last stream 1: the request
	// is processed), answer the request H2C_RAW_ANSWER_DELAY later; ignore
	// PINGs and never close.
	Goaway_Answer,
	// Acknowledge SETTINGS and answer the request, with no GOAWAY; ignore
	// PINGs and never close (the client shuts down on its own).
	Answer,
	// Send a PING on stream 1 (a connection error, PROTOCOL_ERROR) and 64 KiB
	// of PINGs after it, then read the client's frames until its end.
	Bad_Frame,
}

// How long Goaway_Answer keeps the request open after its GOAWAY.
H2C_RAW_ANSWER_DELAY :: 100 * time.Millisecond

// How soon a client ends its side once nothing keeps its connection open,
// and how soon it retires once the peer closed. The peer's own time to close
// after it read the client's end is not counted: a client's close lingers
// until the peer's end (up to a second), and on a loaded machine the peer's
// thread can be that late.
H2C_RAW_PROMPT :: 500 * time.Millisecond

H2C_Raw :: struct {
	listener: net.TCP_Socket,
	mode:     H2C_Raw_Mode,
	code:     u32,
	// The GOAWAY's debug data, when it sends one.
	debug:    []u8,
	worker:   ^thread.Thread,
	saw:      bool,
	// When the peer sent its last frame (the GOAWAY, or the response), read
	// the client's end, and closed.
	last:     time.Tick,
	client_end: time.Tick,
	closed:   time.Tick,
	// What the client sent after its request: GOAWAY and PING (not ACK)
	// frames, counted once it closed.
	goaways:  int,
	pings:    int,
	// The code of the client's last GOAWAY, and how the peer's read of the
	// client's frames ended (nil: at the end, with no reset).
	goaway_code: u32,
	read_error:  net.Network_Error,
}

// Whether input (the client's preface and frames) holds a whole HEADERS frame.
h2c_raw_has_headers :: proc(input: []u8) -> bool {
	PREFACE :: 24
	at := PREFACE
	for at + 9 <= len(input) {
		length := int(input[at]) << 16 | int(input[at + 1]) << 8 | int(input[at + 2])
		if at + 9 + length > len(input) {
			return false
		}
		if input[at + 3] == 1 {
			return true
		}
		at += 9 + length
	}

	return false
}

h2c_raw_serve :: proc(p: ^H2C_Raw) {
	conn, _, accepted := e2e_accept_tcp(p.listener)
	if accepted != nil {
		return
	}
	open := true
	defer if open {
		net.close(conn)
	}
	// The lingering modes never close first: the client must.
	linger := p.mode != .Goaway && p.mode != .Close
	if !linger {
		_ = net.set_option(conn, .Receive_Timeout, 5 * time.Second)
	}
	settings := [9]u8{0, 0, 0, 4, 0, 0, 0, 0, 0}
	_, _ = net.send_tcp(conn, settings[:])
	input: [16384]u8
	have := 0
	for !h2c_raw_has_headers(input[:have]) {
		n, error := net.recv_tcp(conn, input[have:])
		if error != nil || n <= 0 {
			return
		}
		have += n
	}
	sync.atomic_store(&p.saw, true)
	if p.mode == .Bad_Frame {
		// Most of the PINGs stay unread in the client's socket when its
		// engine fails on the first frame.
		frames := make([dynamic]u8, context.temp_allocator)
		append(&frames, ..[]u8{0, 0, 8, 6, 0, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8})
		for len(frames) < 64 << 10 {
			append(&frames, ..[]u8{0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8})
		}
		_, _ = net.send_tcp(conn, frames[:])
		p.last = time.tick_now()
		for have < len(input) {
			n, error := net.recv_tcp(conn, input[have:])
			if error != nil {
				p.read_error = error
				break
			}
			if n <= 0 {
				break
			}
			have += n
		}
		p.client_end = time.tick_now()
		e2e_close_tcp(conn)
		open = false
		p.closed = time.tick_now()
		h2c_raw_count(p, input[:have])
		return
	}
	if p.mode == .Close {
		// End the server's side with a FIN and read what the client still
		// sends until it closes. A close with the client's SETTINGS ack or
		// WINDOW_UPDATE unread makes the kernel send RST instead (macOS
		// does on loopback), and the client then saw a reset, not the end.
		_ = net.shutdown(conn, .Send)
		for {
			scratch: [4096]u8
			n, error := net.recv_tcp(conn, scratch[:])
			if error != nil || n <= 0 {
				break
			}
		}
		return
	}
	if linger {
		ack := [9]u8{0, 0, 0, 4, 1, 0, 0, 0, 0}
		_, _ = net.send_tcp(conn, ack[:])
	}
	if p.mode != .Answer {
		last: u8 = 1 if p.mode == .Goaway_Answer else 0
		length := 8 + len(p.debug)
		goaway := [17]u8{u8(length >> 16), u8(length >> 8), u8(length), 7, 0, 0, 0, 0, 0, 0, 0, 0, last, u8(p.code >> 24), u8(p.code >> 16), u8(p.code >> 8), u8(p.code)}
		_, _ = net.send_tcp(conn, goaway[:])
		if len(p.debug) > 0 {
			_, _ = net.send_tcp(conn, p.debug)
		}
	}
	if p.mode == .Goaway_Answer {
		time.sleep(H2C_RAW_ANSWER_DELAY)
	}
	if p.mode == .Goaway_Answer || p.mode == .Answer {
		// :status 200 (static index 8), END_STREAM | END_HEADERS, stream 1.
		response := [10]u8{0, 0, 1, 1, 0x5, 0, 0, 0, 1, 0x88}
		_, _ = net.send_tcp(conn, response[:])
	}
	p.last = time.tick_now()
	// Keep the connection open until the client lets go of it.
	for {
		into := input[have:]
		scratch: [4096]u8
		if len(into) == 0 {
			into = scratch[:]
		}
		n, error := net.recv_tcp(conn, into)
		if error != nil || n <= 0 {
			break
		}
		if len(input) > have {
			have += n
		}
	}
	p.client_end = time.tick_now()
	e2e_close_tcp(conn)
	open = false
	p.closed = time.tick_now()
	h2c_raw_count(p, input[:have])
}

// Counts the client's GOAWAY and PING frames (not PING ACKs) in input: its
// preface and whole frames.
h2c_raw_count :: proc(p: ^H2C_Raw, input: []u8) {
	PREFACE :: 24
	at := PREFACE
	for at + 9 <= len(input) {
		length := int(input[at]) << 16 | int(input[at + 1]) << 8 | int(input[at + 2])
		if at + 9 + length > len(input) {
			return
		}
		switch input[at + 3] {
		case 7:
			p.goaways += 1
			if length >= 8 {
				p.goaway_code = u32(input[at + 13]) << 24 | u32(input[at + 14]) << 16 | u32(input[at + 15]) << 8 | u32(input[at + 16])
			}
		case 6:
			if input[at + 4] & 1 == 0 {
				p.pings += 1
			}
		}
		at += 9 + length
	}
}

H2C_Raw_Run :: struct {
	fetch:          H2C_Fetch,
	// h2_client_failure when the fetch ended, and when the client retired.
	client_failure: H2C_Ended,
	final:          H2C_Ended,
	// From the peer's last frame to the client's end, as the peer read it,
	// and from the peer's close to the client's retirement.
	client_end:     time.Duration,
	retire:         time.Duration,
	// The client's GOAWAY and PING frames the peer read.
	goaways, pings: int,
	// The code of the client's last GOAWAY, and how the peer's read ended.
	goaway_code:    u32,
	read_error:     net.Network_Error,
}

h2c_raw_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Raw_Run)h.user
	if !h2c_fetch_step(h, &s.fetch) {
		return false
	}
	s.client_failure = h2c_ended(&h.client)

	return true
}

// Runs one GET against a raw peer in the given mode.
h2c_raw_run :: proc(t: ^testing.T, mode: H2C_Raw_Mode, code: u32, run: ^H2C_Raw_Run, debug: []u8 = nil) {
	r: async.Runtime
	h2c_runtime(&r)
	listener, port := loopback_listener()
	peer := H2C_Raw {
		listener = listener,
		mode     = mode,
		code     = code,
		debug    = debug,
	}
	peer.worker = thread.create_and_start_with_poly_data(&peer, h2c_raw_serve)
	h2c_fetch_init(&run.fetch, .GET, fmt.tprintf("http://127.0.0.1:%d/anything", port))
	client := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, client, port, {}, h2c_raw_step, run)
	run.final = client.final
	thread.join(peer.worker)
	thread.destroy(peer.worker)
	net.close(listener)
	end_runtime(t, &r)
	run.client_end = time.tick_diff(peer.last, peer.client_end)
	run.retire = time.tick_diff(peer.closed, client.retired)
	log.infof("%v: the client ended its side %v after the peer's last frame and retired %v after the peer closed (%v after that frame)", mode, run.client_end, run.retire, time.tick_diff(peer.last, client.retired))
	run.goaways, run.pings = peer.goaways, peer.pings
	run.goaway_code, run.read_error = peer.goaway_code, peer.read_error
	free(client, runtime.heap_allocator())
	testing.expect(t, sync.atomic_load(&peer.saw), "the peer saw the request")
}

// The server answers the request with GOAWAY (ENHANCE_YOUR_CALM, last stream
// 0): the exchange ends as a clean end by the peer (docs/errors.md row 12),
// not processed, with the GOAWAY's code, and h2_client_failure keeps the code.
// The GOAWAY's 300 octets of debug data are kept for logs, cut to the first
// 256 (RFC 9113 section 6.8), and stay readable until h2_client_destroy.
@(test)
h2_client_failure_keeps_the_goaway_code :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	debug := make([]u8, 300, context.temp_allocator)
	for &b, i in debug {
		b = u8('a' + i % 26)
	}
	run: H2C_Raw_Run
	h2c_raw_run(t, .Goaway, 0xb, &run, debug)
	testing.expect_value(t, run.client_failure.debug_len, 256)
	testing.expect_value(t, string(run.client_failure.debug_head[:]), "abcdefgh")
	testing.expect_value(t, run.final.debug_len, 256)
	f := &run.fetch
	testing.expectf(t, f.done && f.end == .EOF, "the exchange: %v %v", f.end, f.end_failure)
	testing.expectf(t, f.end_failure.not_processed, "not processed: %v", f.end_failure)
	testing.expect_value(t, f.end_failure.peer_code, u32(0xb))
	testing.expect_value(t, len(f.body), 0)
	testing.expect_value(t, run.client_failure.peer_code, u32(0xb))
	testing.expectf(t, run.final.failure == .EOF, "h2_client_failure at the end: %v", run.final)
	testing.expect_value(t, run.final.peer_code, u32(0xb))
	h2c_fetch_free(f)
}

// The server sends a frame that is a connection error (a PING on a stream)
// with more input behind it: the client sends GOAWAY (PROTOCOL_ERROR) and
// closes with the lingering close, so the server reads that GOAWAY and then
// the end. Before, a failed client aborted its socket over the unread input,
// and the kernel's reset could cost the server the GOAWAY.
@(test)
h2_client_connection_error_goaway_survives_unread_input :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	run: H2C_Raw_Run
	h2c_raw_run(t, .Bad_Frame, 0, &run)
	testing.expectf(t, run.read_error == nil, "the client reset the connection: %v", run.read_error)
	testing.expect_value(t, run.goaways, 1)
	testing.expect_value(t, run.goaway_code, u32(1))
	h2c_fetch_free(&run.fetch)
}

// The server answers the request with a graceful GOAWAY (NO_ERROR, last
// stream 0): the exchange is not processed and ends .Peer_Closed, and once
// the connection ended h2_client_failure says .Peer_Closed too (docs/errors.md
// row 12, whatever the GOAWAY's code), with no code.
@(test)
h2_client_failure_after_a_graceful_goaway_is_peer_closed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	run: H2C_Raw_Run
	h2c_raw_run(t, .Goaway, 0, &run)
	f := &run.fetch
	testing.expectf(t, f.done && f.end == .EOF, "the exchange: %v %v", f.end, f.end_failure)
	testing.expectf(t, f.end_failure.not_processed, "not processed: %v", f.end_failure)
	testing.expectf(t, run.final.failure == .EOF, "h2_client_failure at the end: %v", run.final)
	testing.expect_value(t, run.final.peer_code, u32(0))
	h2c_fetch_free(f)
}

// The server closes the TCP connection after the request, with no GOAWAY: the
// Stream fails, and h2_client_failure keeps the Stream's own error, a clean
// end by the peer too (EOF, row 12) with the transport's cause filled; the
// exchange fails with the same kind and no GOAWAY code.
@(test)
h2_client_failure_keeps_the_stream_error :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	run: H2C_Raw_Run
	h2c_raw_run(t, .Close, 0, &run)
	f := &run.fetch
	testing.expectf(t, f.done && f.end == .EOF, "the exchange: %v %v", f.end, f.end_failure)
	testing.expect_value(t, len(f.body), 0)
	testing.expect_value(t, f.end_failure.peer_code, u32(0))
	testing.expectf(t, run.client_failure.failure == .EOF, "h2_client_failure: %v", run.client_failure)
	testing.expect_value(t, run.client_failure.peer_code, u32(0))
	testing.expectf(t, run.final.failure == .EOF, "h2_client_failure at the end: %v", run.final)
	h2c_fetch_free(f)
}

// The server answers the request with a graceful GOAWAY (NO_ERROR, last
// stream 0), acknowledges SETTINGS, ignores PINGs and never closes: with no
// exchange left open the client closes promptly, with at most one GOAWAY of
// its own and no PING barrier (the server opens no streams a client must
// protect), and its failure is .Peer_Closed, not a timeout.
@(test)
h2_client_closes_promptly_after_a_graceful_goaway :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	run: H2C_Raw_Run
	h2c_raw_run(t, .Goaway_Linger, 0, &run)
	f := &run.fetch
	testing.expectf(t, f.done && f.end == .EOF, "the exchange: %v %v", f.end, f.end_failure)
	testing.expectf(t, f.end_failure.not_processed, "not processed: %v", f.end_failure)
	testing.expectf(t, run.final.failure == .EOF, "h2_client_failure at the end: %v", run.final)
	testing.expectf(t, run.client_end < H2C_RAW_PROMPT, "the client ended its side %v after the GOAWAY", run.client_end)
	testing.expectf(t, run.retire < H2C_RAW_PROMPT, "the client retired %v after the peer closed", run.retire)
	testing.expectf(t, run.goaways <= 1, "the client sent %d GOAWAYs", run.goaways)
	testing.expectf(t, run.pings == 0, "the client sent %d PINGs", run.pings)
	h2c_fetch_free(f)
}

// The server's graceful GOAWAY keeps the open request (last stream 1), and
// the server answers it a little later, ignores PINGs and never closes: the
// exchange completes, and the client closes promptly once it has.
@(test)
h2_client_finishes_an_exchange_then_closes_after_goaway :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	run: H2C_Raw_Run
	h2c_raw_run(t, .Goaway_Answer, 0, &run)
	f := &run.fetch
	testing.expectf(t, f.done && f.error == nil, "the exchange: %v %v", f.error, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expectf(t, !f.end_failure.not_processed, "processed: %v", f.end_failure)
	testing.expectf(t, run.final.failure == .EOF, "h2_client_failure at the end: %v", run.final)
	testing.expectf(t, run.client_end < H2C_RAW_PROMPT, "the client ended its side %v after the response", run.client_end)
	testing.expectf(t, run.retire < H2C_RAW_PROMPT, "the client retired %v after the peer closed", run.retire)
	testing.expectf(t, run.goaways <= 1, "the client sent %d GOAWAYs", run.goaways)
	testing.expectf(t, run.pings == 0, "the client sent %d PINGs", run.pings)
	h2c_fetch_free(f)
}

// The server answers and stays, ignoring PINGs: h2_client_shutdown, once the
// exchange ended, sends one GOAWAY and closes promptly, with no PING barrier
// the server would have to answer.
@(test)
h2_client_shutdown_closes_promptly :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	run: H2C_Raw_Run
	h2c_raw_run(t, .Answer, 0, &run)
	f := &run.fetch
	testing.expectf(t, f.done && f.error == nil, "the exchange: %v %v", f.error, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expectf(t, run.client_end < H2C_RAW_PROMPT, "the client ended its side %v after the response", run.client_end)
	testing.expectf(t, run.retire < H2C_RAW_PROMPT, "the client retired %v after the peer closed", run.retire)
	testing.expect_value(t, run.goaways, 1)
	testing.expectf(t, run.pings == 0, "the client sent %d PINGs", run.pings)
	h2c_fetch_free(f)
}

// --- a scripted peer that answers frame by frame ---

H2C_Script_Mode :: enum {
	// Stream 1: a head, DATA "ok" with END_STREAM, then RST_STREAM(NO_ERROR)
	// while the client still uploads (RFC 9113 section 8.1). Later streams:
	// a head with END_STREAM.
	Answer_Then_Reset,
	// Every stream: a head, DATA "ok" with END_STREAM, and nothing more, so
	// a client still uploading on stream 1 stays blocked on its stream window.
	Answer,
	// Stream 1: a head and DATA "ok" without END_STREAM, then
	// RST_STREAM(NO_ERROR): the response never ended.
	Reset_Before_End,
	// Stream 1: a head, DATA "ok" with END_STREAM, then RST_STREAM(CANCEL)
	// while the client still uploads: a complete response, then a reset
	// with a code other than NO_ERROR. Later streams: a head with END_STREAM.
	Answer_Then_Cancel,
	// H2C_Script.interims 1xx heads, alternately 100 and 103, then a head
	// with END_STREAM.
	Informational,
	// Stream 1: RST_STREAM(REFUSED_STREAM). Later streams: a head with
	// END_STREAM.
	Refuse,
	// Stream 1: 300 PINGs before its answer, past the client's unproductive
	// budget.
	Ping_Flood,
	// Stream 1: a head, DATA "ok", trailers (grpc-status: 0) with
	// END_STREAM, then RST_STREAM(NO_ERROR) while the client still uploads,
	// as a gRPC server does. Later streams: a head with END_STREAM.
	Trailers_Then_Reset,
	// Stream 1: a head with END_STREAM, then DATA and a second head on the
	// same stream, which the server already ended. Later streams: a head
	// with END_STREAM.
	Extra_After_End,
	// Stream 1: a 100 (Continue), then the connection closes.
	Continue_Then_Close,
	// Never acknowledges the client's SETTINGS, and answers nothing.
	No_Settings_Ack,
	// Answers the preface in HTTP/1.1, not with SETTINGS.
	Http1,
	// SETTINGS_MAX_CONCURRENT_STREAMS 1 (or H2C_Script.limit); answers held
	// until the client has been silent for 100 ms, so a client past the
	// limit would show in H2C_Script.max_open. With H2C_Script.change_to, a
	// SETTINGS with that limit goes out before the first answer, and
	// max_changed counts from then on.
	Limit_One,
	// Closes the connection as soon as it accepted it: no SETTINGS.
	Close_At_Once,
	// Wide stream windows (SETTINGS_INITIAL_WINDOW_SIZE 2^31-1); once the
	// first request arrived it reads nothing more, until H2C_Script.stop.
	Stop_Reading,
	// Wide stream windows; once 64 KiB of the upload arrived it resets the
	// TCP connection (SO_LINGER 0).
	Reset_Mid_Upload,
	// Every stream: a head with H2C_Script.status, then DATA "ok" with
	// END_STREAM.
	Status,
	// Every stream: a 200 head without END_STREAM, then DATA "ok" with
	// END_STREAM, whatever the method (a HEAD response has no content, RFC
	// 9113 section 8.1.1).
	Head_With_Data,
	// Stream 1 is answered (200, END_STREAM) once its request ended; every
	// DATA frame of it is recorded in data_frames, empty_ends and
	// data_ends.
	Answer_At_End,
	// Stream 1: a 200 head with END_STREAM whose field block is 4 KiB on the
	// wire but decodes past the client's header_list_bytes (one 4000-octet
	// field inserted into the dynamic table, then indexed twenty times).
	// Later streams: a head with END_STREAM.
	Oversized_Head,
}

H2C_Script :: struct {
	listener:  net.TCP_Socket,
	mode:      H2C_Script_Mode,
	interims:  int,
	worker:    ^thread.Thread,
	// Ping_Flood: the thread that sends the flood and the response.
	flood:     ^thread.Thread,
	// What the client sent: requests (HEADERS), DATA octets on stream 1,
	// and its RST_STREAM frames with the last one's stream and code.
	requests:  int,
	uploaded:  int,
	resets:    int,
	reset_stream: u32,
	reset_code:   u32,
	// The client's GOAWAY frames and the last one's code.
	goaways:      int,
	goaway_code:  u32,
	// Limit_One: streams the client opened that are not answered yet, the
	// most at once, and which wait.
	open:         int,
	max_open:     int,
	held:         [dynamic]u32,
	limit:        u32,
	change_to:    u32,
	changed:      bool,
	max_changed:  int,
	// Stop_Reading: the test is done with the peer.
	stop:         bool,
	// Status: the status every answer carries.
	status:       int,
	// Answer_At_End: the client's DATA frames on stream 1, those that were
	// empty with END_STREAM, and those that carried octets and END_STREAM.
	data_frames:  int,
	empty_ends:   int,
	data_ends:    int,
	// Limit_One with change_to 0 and raise_after above zero: requests the
	// client opened while the limit was 0; after raise_after silent periods
	// (100 ms each) the server raises the limit to raise_to.
	raise_to:     u32,
	raise_after:  int,
	raised:       bool,
	zero_requests: int,
	zero_quiet:   int,
}

// The Ping_Flood peer's flood: 300 PINGs, past the client's budget, then the
// response.
h2c_script_flood :: proc(conn: net.TCP_Socket, stream: u32) {
	for i in 0 ..< 300 {
		ping := [8]u8{1, 2, 3, 4, 5, 6, u8(i >> 8), u8(i)}
		h2c_script_send(conn, 6, 0, 0, ping[:])
	}
	h2c_script_status(conn, stream, 200, true)
}

// One frame at a time: the Ping_Flood peer sends from a thread of its own
// while its reading loop answers frames (h2c_script_flood).
h2c_script_send_lock: sync.Mutex

h2c_script_send :: proc(conn: net.TCP_Socket, kind, flags: u8, stream: u32, payload: []u8) {
	sync.mutex_lock(&h2c_script_send_lock)
	defer sync.mutex_unlock(&h2c_script_send_lock)
	head := [9]u8 {
		u8(len(payload) >> 16), u8(len(payload) >> 8), u8(len(payload)), kind, flags,
		u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream),
	}
	_, _ = net.send_tcp(conn, head[:])
	if len(payload) > 0 {
		_, _ = net.send_tcp(conn, payload)
	}
}

// A HEADERS frame with one :status field: static index 8 for 200, otherwise
// a literal with the :status name (index 8) and three digits.
h2c_script_status :: proc(conn: net.TCP_Socket, stream: u32, status: int, end_stream: bool) {
	flags: u8 = 0x4 | (0x1 if end_stream else 0)
	if status == 200 {
		block := [1]u8{0x88}
		h2c_script_send(conn, 1, flags, stream, block[:])
		return
	}
	block := [5]u8{0x08, 3, u8('0' + status / 100), u8('0' + status / 10 % 10), u8('0' + status % 10)}
	h2c_script_send(conn, 1, flags, stream, block[:])
}

h2c_script_serve :: proc(p: ^H2C_Script) {
	conn, _, accepted := e2e_accept_tcp(p.listener)
	if accepted != nil {
		return
	}
	// A reset mid-upload sets a zero linger: its close must be the reset
	// alone, without a FIN first.
	defer if p.mode == .Reset_Mid_Upload {
		net.close(conn)
	} else {
		e2e_close_tcp(conn)
	}
	// Before the close: the flood's thread sends on conn.
	defer if p.flood != nil {
		thread.join(p.flood)
		thread.destroy(p.flood)
		p.flood = nil
	}
	if p.mode == .Close_At_Once {
		return
	}
	_ = net.set_option(conn, .Receive_Timeout, 10 * time.Second)
	switch p.mode {
	case .Close_At_Once:
	case .Http1:
		_, _ = net.send_tcp(conn, transmute([]u8)string("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
	case .Limit_One:
		_ = net.set_option(conn, .Receive_Timeout, 100 * time.Millisecond)
		limit := max(p.limit, 1)
		one := [6]u8{0, 3, u8(limit >> 24), u8(limit >> 16), u8(limit >> 8), u8(limit)}
		h2c_script_send(conn, 4, 0, 0, one[:])
	case .Stop_Reading, .Reset_Mid_Upload:
		wide := [6]u8{0, 4, 0x7f, 0xff, 0xff, 0xff}
		h2c_script_send(conn, 4, 0, 0, wide[:])
	case .Answer_Then_Reset, .Answer, .Reset_Before_End, .Answer_Then_Cancel, .Informational, .Refuse, .Ping_Flood,
	     .Trailers_Then_Reset, .Extra_After_End, .Continue_Then_Close, .No_Settings_Ack, .Status, .Head_With_Data,
	     .Answer_At_End, .Oversized_Head:
		h2c_script_send(conn, 4, 0, 0, nil)
	}
	defer delete(p.held)
	quiet := 0
	// Wide windows: the client uploads as fast as it can.
	wide := [4]u8{0x7f, 0xff, 0, 0}
	h2c_script_send(conn, 8, 0, 0, wide[:])
	input: [65536]u8
	have := 0
	PREFACE :: 24
	skipped := false
	for {
		n, error := net.recv_tcp(conn, input[have:])
		if p.mode == .Limit_One && (error == .Timeout || error == .Would_Block) {
			// The client is silent: answer what waits, in order.
			zeroed := p.changed && p.change_to == 0 && !p.raised
			if (p.change_to > 0 || p.raise_after > 0) && !p.changed && len(p.held) > 0 {
				p.changed = true
				limit := p.change_to
				changed := [6]u8{0, 3, u8(limit >> 24), u8(limit >> 16), u8(limit >> 8), u8(limit)}
				h2c_script_send(conn, 4, 0, 0, changed[:])
			} else if zeroed {
				p.zero_quiet += 1
				if p.zero_quiet >= p.raise_after {
					p.raised = true
					limit := p.raise_to
					raised := [6]u8{0, 3, u8(limit >> 24), u8(limit >> 16), u8(limit >> 8), u8(limit)}
					h2c_script_send(conn, 4, 0, 0, raised[:])
				}
			}
			for stream in p.held {
				h2c_script_status(conn, stream, 200, true)
			}
			p.open = 0
			clear(&p.held)
			quiet += 1
			if quiet > 100 {
				return
			}
			continue
		}
		quiet = 0
		if error != nil || n <= 0 {
			return
		}
		have += n
		at := 0
		if !skipped {
			if have < PREFACE {
				continue
			}
			at, skipped = PREFACE, true
		}
		for at + 9 <= have {
			length := int(input[at]) << 16 | int(input[at + 1]) << 8 | int(input[at + 2])
			if at + 9 + length > have {
				break
			}
			kind, flags := input[at + 3], input[at + 4]
			stream := (u32(input[at + 5]) & 0x7f) << 24 | u32(input[at + 6]) << 16 | u32(input[at + 7]) << 8 | u32(input[at + 8])
			payload := input[at + 9:at + 9 + length]
			at += 9 + length
			switch kind {
			case 4:
				if flags & 1 == 0 && p.mode != .No_Settings_Ack {
					h2c_script_send(conn, 4, 1, 0, nil)
				}
			case 7:
				p.goaways += 1
				if len(payload) == 8 {
					p.goaway_code = u32(payload[4]) << 24 | u32(payload[5]) << 16 | u32(payload[6]) << 8 | u32(payload[7])
				}
			case 3:
				p.resets += 1
				p.reset_stream = stream
				if len(payload) == 4 {
					p.reset_code = u32(payload[0]) << 24 | u32(payload[1]) << 16 | u32(payload[2]) << 8 | u32(payload[3])
				}
			case 0:
				if stream == 1 {
					p.uploaded += length
				}
				if p.mode == .Answer_At_End && stream == 1 {
					p.data_frames += 1
					if flags & 1 != 0 {
						if length == 0 {
							p.empty_ends += 1
						} else {
							p.data_ends += 1
						}
						h2c_script_status(conn, stream, 200, true)
					}
				}
				if p.mode == .Reset_Mid_Upload && p.uploaded >= 65536 {
					_ = net.set_option(conn, .Linger, time.Duration(0))
					return
				}
			case 1:
				p.requests += 1
				if p.mode == .Answer_At_End && stream == 1 {
					if flags & 1 != 0 {
						h2c_script_status(conn, stream, 200, true)
					}
					continue
				}
				if p.mode == .Limit_One && p.changed && p.change_to == 0 && !p.raised {
					p.zero_requests += 1
				}
				if p.mode == .Limit_One {
					p.open += 1
					p.max_open = max(p.max_open, p.open)
					if p.changed {
						p.max_changed = max(p.max_changed, p.open)
					}
					append(&p.held, stream)
					continue
				}
				if p.mode == .No_Settings_Ack || p.mode == .Http1 || p.mode == .Reset_Mid_Upload {
					continue
				}
				if p.mode == .Stop_Reading {
					for !sync.atomic_load(&p.stop) {
						time.sleep(20 * time.Millisecond)
					}
					return
				}
				if p.mode == .Continue_Then_Close && stream == 1 {
					h2c_script_status(conn, stream, 100, false)
					h2c_script_end(conn)
					return
				}
				h2c_script_answer(p, conn, stream)
			}
		}
		copy(input[:], input[at:have])
		have -= at
	}
}

// The peer's clean end: its FIN, then what the client still sends (an ACK
// it owed) is read until the client closes, a hang guard of the 10 s receive
// timeout. A socket closed over unread input, or written to after its close,
// answers with a reset, which the client reads in place of the end.
h2c_script_end :: proc(conn: net.TCP_Socket) {
	_ = net.shutdown(conn, .Send)
	drain: [4096]u8
	for {
		n, error := net.recv_tcp(conn, drain[:])
		if error != nil || n <= 0 {
			return
		}
	}
}

h2c_script_answer :: proc(p: ^H2C_Script, conn: net.TCP_Socket, stream: u32) {
	ok := transmute([]u8)string("ok")
	no_error := [4]u8{}
	switch p.mode {
	case .Answer:
		h2c_script_status(conn, stream, 200, false)
		h2c_script_send(conn, 0, 1, stream, ok)
	case .Answer_Then_Reset, .Reset_Before_End, .Answer_Then_Cancel:
		if stream != 1 {
			h2c_script_status(conn, stream, 200, true)
			return
		}
		h2c_script_status(conn, stream, 200, false)
		if p.mode == .Answer_Then_Cancel {
			// The DATA frame with END_STREAM and the RST_STREAM(CANCEL) in
			// one write, so the client takes both in one read and the code
			// is in the exchange's failure when the read of the complete
			// response ends; with two writes the read may end between them.
			both := [24]u8 {
				0, 0, 2, 0, 1, 0, 0, 0, u8(stream), 'o', 'k',
				0, 0, 4, 3, 0, 0, 0, 0, u8(stream), 0, 0, 0, 8,
			}
			_, _ = net.send_tcp(conn, both[:])
			return
		}
		h2c_script_send(conn, 0, 0 if p.mode == .Reset_Before_End else 1, stream, ok)
		h2c_script_send(conn, 3, 0, stream, no_error[:])
	case .Informational:
		for i in 0 ..< p.interims {
			h2c_script_status(conn, stream, 100 if i % 2 == 0 else 103, false)
		}
		h2c_script_status(conn, stream, 200, true)
	case .Refuse:
		if stream != 1 {
			h2c_script_status(conn, stream, 200, true)
			return
		}
		refused := [4]u8{0, 0, 0, 7}
		h2c_script_send(conn, 3, 0, stream, refused[:])
	case .Ping_Flood:
		if stream == 1 && p.flood == nil {
			// From a thread of its own, so this peer goes on reading while
			// it floods: the client answers with its GOAWAY and closes,
			// reading the peer out for one second at most
			// (STREAM_CLOSE_LINGER). A peer that read only once it had sent
			// everything read after that, on a loaded host, when the
			// client's reset (its close with the flood unread) had
			// discarded the GOAWAY from its receive queue: 0 GOAWAYs in 14
			// of 36 runs, the client ending with ENHANCE_YOUR_CALM in all.
			p.flood = thread.create_and_start_with_poly_data2(conn, stream, h2c_script_flood)
			return
		}
		h2c_script_status(conn, stream, 200, true)
	case .Trailers_Then_Reset:
		if stream != 1 {
			h2c_script_status(conn, stream, 200, true)
			return
		}
		h2c_script_status(conn, stream, 200, false)
		h2c_script_send(conn, 0, 0, stream, ok)
		// A literal field without indexing, new name: grpc-status: 0.
		trailers := [15]u8{0x00, 11, 'g', 'r', 'p', 'c', '-', 's', 't', 'a', 't', 'u', 's', 1, '0'}
		h2c_script_send(conn, 1, 0x5, stream, trailers[:])
		h2c_script_send(conn, 3, 0, stream, no_error[:])
	case .Extra_After_End:
		h2c_script_status(conn, stream, 200, true)
		if stream == 1 {
			h2c_script_send(conn, 0, 0, stream, ok)
			h2c_script_status(conn, stream, 200, true)
		}
	case .Status:
		h2c_script_status(conn, stream, p.status, false)
		h2c_script_send(conn, 0, 1, stream, ok)
	case .Head_With_Data:
		h2c_script_status(conn, stream, 200, false)
		h2c_script_send(conn, 0, 1, stream, ok)
	case .Oversized_Head:
		if stream != 1 {
			h2c_script_status(conn, stream, 200, true)
			return
		}
		// :status 200 (static index 8); a literal with incremental indexing
		// (RFC 7541 section 6.2.1), new name "x", a 4000-octet value (the
		// entry is 4033 octets, within the client's 4096-octet table); then
		// twenty indexed fields for dynamic index 1 (static size 61 + 1 =
		// 62, 0xbe): 21 x 4033 octets of field list from 4 KiB of block.
		block := make([dynamic]u8, context.temp_allocator)
		append(&block, 0x88, 0x40, 0x01, 'x', 0x7f, 0xa1, 0x1e)
		for _ in 0 ..< 4000 {
			append(&block, 'a')
		}
		for _ in 0 ..< 20 {
			append(&block, 0xbe)
		}
		h2c_script_send(conn, 1, 0x4 | 0x1, stream, block[:])
	case .Continue_Then_Close, .No_Settings_Ack, .Http1, .Limit_One, .Close_At_Once, .Stop_Reading, .Reset_Mid_Upload,
	     .Answer_At_End:
		h2c_script_status(conn, stream, 200, true)
	}
}

// RFC 9113 section 8.7: a stream reset with REFUSED_STREAM was not
// processed, so h2_exchange_not_processed says it may be sent again, with the
// reset's code; the connection takes the next request.
@(test)
h2_client_reports_a_refused_stream_not_processed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := H2C_Script{mode = .Refuse}
	run: H2C_Script_Run
	h2c_script_run(t, &peer, &run, nil, true)
	f := &run.first
	testing.expectf(t, f.done && f.error == .Peer_Reset, "the refused exchange: %v %v", f.end, f.failure)
	testing.expectf(t, f.end_failure.not_processed, "not processed: %v", f.end_failure)
	testing.expect_value(t, f.end_failure.peer_code, u32(7))
	second := &run.second
	testing.expectf(t, second.done && second.error == nil && second.status == 200, "the next request: %v %v %d", second.end, second.failure, second.status)
	h2c_fetch_free(f)
	h2c_fetch_free(second)
}

H2C_Script_Run :: struct {
	first, second: H2C_Fetch,
	// Fetch second on the same connection once first ended.
	again:         bool,
	// The first fetch is a HEAD (with no upload).
	head:          bool,
	// The first fetch's upload goes with content_length -1.
	unknown_length: bool,
	// What the client said once it retired (H2C.final).
	final:         H2C_Ended,
}

h2c_script_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Script_Run)h.user
	if !h2c_fetch_step(h, &s.first) {
		return false
	}
	return !s.again || h2c_fetch_step(h, &s.second)
}

// Runs a POST of upload (a GET when it is empty) against a scripted peer, and
// a second GET on the same connection when again.
h2c_script_run :: proc(
	t: ^testing.T,
	peer: ^H2C_Script,
	run: ^H2C_Script_Run,
	upload: []u8,
	again: bool,
	config: async.H2_Client_Config = {},
	dial_timeout: time.Duration = 0,
) {
	r: async.Runtime
	h2c_runtime(&r)
	listener, port := loopback_listener()
	peer.listener = listener
	peer.worker = thread.create_and_start_with_poly_data(peer, h2c_script_serve)
	url := fmt.tprintf("http://127.0.0.1:%d/script", port)
	h2c_fetch_init(&run.first, .POST if len(upload) > 0 else .HEAD if run.head else .GET, url)
	run.first.upload = upload
	run.first.content_length = i64(len(upload)) if len(upload) > 0 && !run.unknown_length else -1
	h2c_fetch_init(&run.second, .GET, url)
	run.again = again
	client := new(H2C, runtime.heap_allocator())
	client.dial_timeout = dial_timeout
	h2c_run(t, &r, client, port, config, h2c_script_step, run)
	run.final = client.final
	thread.join(peer.worker)
	thread.destroy(peer.worker)
	net.close(listener)
	end_runtime(t, &r)
	free(client, runtime.heap_allocator())
}

// RFC 9110 section 15: a status outside 100..599 is processed as a 5xx, and
// RFC 9113 section 8.1.1 makes only a :status that is not three digits
// malformed. A 600 and a 999 reach the caller verbatim, with their body, and
// the connection takes the next request.
@(test)
h2_client_takes_a_status_from_600_to_999 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	for status in ([2]int{600, 999}) {
		peer := H2C_Script{mode = .Status, status = status}
		run: H2C_Script_Run
		h2c_script_run(t, &peer, &run, nil, true)
		f := &run.first
		testing.expectf(t, f.done && f.error == nil && f.end == .EOF, "%d: %v %v", status, f.end, f.failure)
		testing.expect_value(t, f.status, status)
		testing.expect_value(t, string(f.body[:]), "ok")
		second := &run.second
		testing.expectf(t, second.done && second.error == nil && second.status == status, "%d, the next request: %v %v", status, second.end, second.failure)
		testing.expect_value(t, peer.resets, 0)
		testing.expect_value(t, peer.goaway_code, u32(0))
		h2c_fetch_free(f)
		h2c_fetch_free(second)
	}
}

// A HEAD response has no content (RFC 9113 section 8.1.1). A server that
// sends DATA after the head anyway: the head reaches the caller as a success
// with an empty body (Go's transport does the same), the DATA is discarded,
// the stream is reset with PROTOCOL_ERROR, and the connection takes the next
// request.
@(test)
h2_client_delivers_a_head_response_followed_by_data :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := H2C_Script{mode = .Head_With_Data}
	run := H2C_Script_Run{head = true}
	h2c_script_run(t, &peer, &run, nil, true)
	f := &run.first
	testing.expectf(t, f.done && f.headed && f.error == nil && f.end == .EOF, "the HEAD: %v %v", f.end, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expect_value(t, len(f.body), 0)
	testing.expect_value(t, peer.resets, 1)
	testing.expect_value(t, peer.reset_stream, u32(1))
	testing.expect_value(t, peer.reset_code, u32(1))
	second := &run.second
	testing.expectf(t, second.done && second.error == nil && second.status == 200, "the next request: %v %v", second.end, second.failure)
	testing.expect_value(t, string(second.body[:]), "ok")
	testing.expect_value(t, peer.goaway_code, u32(0))
	h2c_fetch_free(f)
	h2c_fetch_free(second)
}

// A body of known length ends with the DATA frame that reaches
// content_length: it carries END_STREAM, and no empty DATA frame follows
// (RFC 9113 section 8.1; Go's transport ends the stream the same way). Trailers
// after such a body are .Unsupported_Operation, as on HTTP/1.1.
@(test)
h2_client_ends_a_known_length_body_on_its_last_data :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	upload := make([]u8, 40000, context.temp_allocator)
	peer := H2C_Script{mode = .Answer_At_End}
	run: H2C_Script_Run
	h2c_script_run(t, &peer, &run, upload, false)
	f := &run.first
	testing.expectf(t, f.done && f.error == nil && f.end == .EOF, "the exchange: %v %v", f.end, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expect_value(t, peer.uploaded, len(upload))
	testing.expect_value(t, peer.data_ends, 1)
	testing.expect_value(t, peer.empty_ends, 0)
	testing.expect_value(t, peer.data_frames, 3)
	h2c_fetch_free(f)

	trailed := H2C_Script{mode = .Answer_At_End}
	with_trailers: H2C_Script_Run
	with_trailers.first.trailers = []http.Header{{"x-checksum", "abc"}}
	h2c_script_run(t, &trailed, &with_trailers, upload, false)
	g := &with_trailers.first
	testing.expectf(t, g.done && !g.finished, "trailers after a known length: %v %v", g.end, g.failure)
	testing.expect_value(t, trailed.data_ends, 1)
	h2c_fetch_free(g)
}

// RFC 9110 section 6.5.1: a cookie may not be a request trailer
// (http.trailer_field_forbidden, the list HTTP/1.1 and HTTP/3 share).
// h2_exchange_finish refuses the list with .Reserved_Header and sends none of
// it; the response still arrives.
@(test)
h2_client_refuses_a_forbidden_request_trailer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	upload := make([]u8, 100, context.temp_allocator)
	peer := H2C_Script{mode = .Answer}
	run := H2C_Script_Run{unknown_length = true}
	run.first.trailers = []http.Header{{"x-checksum", "abc"}, {"Cookie", "a=1"}}
	h2c_script_run(t, &peer, &run, upload, false)
	f := &run.first
	testing.expectf(t, f.done && !f.finished && f.status == 200, "the exchange: %v %v %d", f.end, f.failure, f.status)
	testing.expect_value(t, f.finish_error, async.Error(async.HTTP_Error.Reserved_Header))
	h2c_fetch_free(f)
}

// RFC 9113 section 8.1: a server that sent a whole response may reset the
// stream with NO_ERROR to stop the request body it does not want. The client
// delivers the response as a success, gives up its upload, and the connection
// takes the next request. Whether the server's reset or the client's
// destroy of the ended exchange comes first is a race: the client then
// resets the stream with NO_ERROR, never CANCEL, or not at all.
@(test)
h2_client_takes_a_complete_response_then_reset_no_error :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	upload := make([]u8, 4 << 20, context.temp_allocator)
	peer := H2C_Script{mode = .Answer_Then_Reset}
	run: H2C_Script_Run
	h2c_script_run(t, &peer, &run, upload, true)
	f := &run.first
	testing.expectf(t, f.done && f.error == nil && f.end == .EOF, "the exchange: %v %v", f.end, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expect_value(t, string(f.body[:]), "ok")
	testing.expectf(t, f.uploaded < len(upload) && !f.finished, "the upload stopped (%d of %d octets)", f.uploaded, len(upload))
	second := &run.second
	testing.expectf(t, second.done && second.error == nil, "the next request: %v %v", second.end, second.failure)
	testing.expect_value(t, second.status, 200)
	testing.expect_value(t, peer.requests, 2)
	testing.expectf(
		t,
		peer.resets == 0 || (peer.resets == 1 && peer.reset_stream == 1 && peer.reset_code == 0),
		"the client reset stream %d (code %d), %d resets",
		peer.reset_stream,
		peer.reset_code,
		peer.resets,
	)
	h2c_fetch_free(f)
	h2c_fetch_free(second)
}

// A server that cancels the upload once it answered sends RST_STREAM(CANCEL)
// after a complete response, where RFC 9113 section 8.1 names NO_ERROR. The
// reset cannot take back the response: the client delivers the head and the
// body it had buffered, ends the exchange as complete (.EOF), keeps the code
// for h2_exchange_peer_code, and the connection takes the next request, as
// Go's transport does. Before, the buffered body was dropped and the read
// failed .Peer_Reset.
@(test)
h2_client_keeps_a_complete_response_then_reset_cancel :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	upload := make([]u8, 4 << 20, context.temp_allocator)
	peer := H2C_Script{mode = .Answer_Then_Cancel}
	run: H2C_Script_Run
	h2c_script_run(t, &peer, &run, upload, true)
	f := &run.first
	testing.expectf(t, f.done && f.error == nil && f.end == .EOF, "the exchange: %v %v", f.end, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expect_value(t, string(f.body[:]), "ok")
	testing.expect_value(t, f.end_failure.peer_code, u32(8))
	testing.expectf(t, f.uploaded < len(upload) && !f.finished, "the upload stopped (%d of %d octets)", f.uploaded, len(upload))
	second := &run.second
	testing.expectf(t, second.done && second.error == nil, "the next request: %v %v", second.end, second.failure)
	testing.expect_value(t, second.status, 200)
	testing.expect_value(t, peer.requests, 2)
	h2c_fetch_free(f)
	h2c_fetch_free(second)
}

// A response head that the client's HPACK decoder drops for its decoded size
// (over header_list_bytes, RFC 9113 section 10.5.1) is this side's bound: the
// exchange fails .Capacity with Header_Oversized, as the HTTP/1.1 client
// reports the same bound, with no peer code (the RST_STREAM(ENHANCE_YOUR_CALM)
// on the wire is the client's own), and the connection takes the next
// request. Before, the exchange failed .Peer_Reset with peer code 0xb, as if
// the server had reset it.
@(test)
h2_client_reports_an_oversized_response_head_as_its_own_bound :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := H2C_Script{mode = .Oversized_Head}
	run: H2C_Script_Run
	h2c_script_run(t, &peer, &run, nil, true)
	f := &run.first
	testing.expectf(t, f.done && f.error == .Capacity, "the exchange: %v %v", f.end, f.failure)
	testing.expect_value(t, f.failure, async.Error(async.HTTP_Error.Header_Oversized))
	testing.expect_value(t, f.end_failure.peer_code, u32(0))
	testing.expect(t, !f.end_failure.not_processed, "a response the server sent is not unprocessed")
	testing.expect_value(t, peer.resets, 1)
	testing.expect_value(t, peer.reset_code, u32(0xb))
	second := &run.second
	testing.expectf(t, second.done && second.error == nil && second.status == 200, "the next request: %v %v", second.end, second.failure)
	testing.expect_value(t, peer.requests, 2)
	h2c_fetch_free(f)
	h2c_fetch_free(second)
}

// A whole response arrived while the upload is blocked on the stream window:
// destroying the ended exchange stops the upload with RST_STREAM(NO_ERROR),
// as a server stops one it no longer needs (RFC 9113 section 8.1), not
// CANCEL: the exchange succeeded. The connection takes the next request.
@(test)
h2_client_stops_its_upload_with_no_error_after_a_complete_response :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	upload := make([]u8, 4 << 20, context.temp_allocator)
	peer := H2C_Script{mode = .Answer}
	run: H2C_Script_Run
	h2c_script_run(t, &peer, &run, upload, true)
	f := &run.first
	testing.expectf(t, f.done && f.error == nil && f.end == .EOF, "the exchange: %v %v", f.end, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expect_value(t, string(f.body[:]), "ok")
	testing.expectf(t, f.uploaded < len(upload) && !f.finished, "the upload stopped (%d of %d octets)", f.uploaded, len(upload))
	second := &run.second
	testing.expectf(t, second.done && second.error == nil, "the next request: %v %v", second.end, second.failure)
	testing.expect_value(t, second.status, 200)
	testing.expect_value(t, peer.requests, 2)
	testing.expect_value(t, peer.resets, 1)
	testing.expect_value(t, peer.reset_stream, u32(1))
	testing.expect_value(t, peer.reset_code, u32(0))
	h2c_fetch_free(f)
	h2c_fetch_free(second)
}

// RST_STREAM(NO_ERROR) before the response ended is a reset like any other:
// the exchange fails with .Peer_Reset and the code.
@(test)
h2_client_fails_a_response_reset_no_error_before_its_end :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	upload := make([]u8, 4 << 20, context.temp_allocator)
	peer := H2C_Script{mode = .Reset_Before_End}
	run: H2C_Script_Run
	h2c_script_run(t, &peer, &run, upload, false)
	f := &run.first
	testing.expectf(t, f.done && f.end == .Peer_Reset, "the exchange: %v %v", f.end, f.failure)
	testing.expect_value(t, f.end_failure.peer_code, u32(0))
	testing.expect(t, !f.end_failure.not_processed, "processed")
	h2c_fetch_free(f)
}

// 1xx heads before the final one are skipped, a 103 (Early Hints) among them:
// the exchange sees 200. One more than max_informational fails it with
// .Capacity (Too_Many_Informational) and resets the stream with CANCEL.
@(test)
h2_client_skips_informational_heads_up_to_its_cap :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)

	peer := H2C_Script{mode = .Informational, interims = 2}
	run: H2C_Script_Run
	h2c_script_run(t, &peer, &run, nil, false, {max_informational = 2})
	f := &run.first
	testing.expectf(t, f.done && f.error == nil, "the exchange: %v %v", f.end, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expect_value(t, peer.resets, 0)
	h2c_fetch_free(f)

	over := H2C_Script{mode = .Informational, interims = 3}
	flooded: H2C_Script_Run
	h2c_script_run(t, &over, &flooded, nil, false, {max_informational = 2})
	g := &flooded.first
	testing.expectf(t, g.done && g.end == .Capacity, "the exchange: %v %v", g.end, g.failure)
	testing.expectf(t, fmt.tprint(g.failure) == "Too_Many_Informational", "why: %v", g.failure)
	testing.expect_value(t, g.status, 0)
	testing.expect_value(t, over.resets, 1)
	testing.expect_value(t, over.reset_stream, u32(1))
	testing.expect_value(t, over.reset_code, u32(8))
	h2c_fetch_free(g)
}

// Runs fetches against a scripted peer, begun at once from index later on
// once the ones before it are done (H2C_Fetches).
h2c_script_fetches :: proc(t: ^testing.T, peer: ^H2C_Script, fetches: []H2C_Fetch, later := 0, config: async.H2_Client_Config = {}) {
	r: async.Runtime
	h2c_runtime(&r)
	listener, port := loopback_listener()
	peer.listener = listener
	peer.worker = thread.create_and_start_with_poly_data(peer, h2c_script_serve)
	url := fmt.tprintf("http://127.0.0.1:%d/script", port)
	for &f in fetches {
		h2c_fetch_init(&f, .GET, url)
	}
	run := H2C_Fetches{fetches = fetches, later = later}
	client := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, client, port, config, h2c_fetches_step, &run)
	thread.join(peer.worker)
	thread.destroy(peer.worker)
	net.close(listener)
	end_runtime(t, &r)
	free(client, runtime.heap_allocator())
}

// The flood budgets hold on the client too (RFC 9113 section 10.5): a server
// that sends 300 PINGs, past the client's unproductive budget, loses the
// connection with ENHANCE_YOUR_CALM, and the exchange fails. The code is the
// client's own record of its GOAWAY (h2_client_sent_code). The peer's copy
// is checked only when it arrived: the client closes reading the peer out
// for one second at most (STREAM_CLOSE_LINGER), and a peer the loaded host
// did not run meanwhile can lose the GOAWAY to the reset that ends the
// connection, whether it reads as it floods (it does) or after.
@(test)
h2_client_ends_a_ping_flood :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := H2C_Script{mode = .Ping_Flood}
	run: H2C_Script_Run
	h2c_script_run(t, &peer, &run, nil, false)
	f := &run.first
	testing.expectf(t, f.done && (f.error != nil || f.begin_error != nil), "the exchange: %v %v", f.end, f.failure)
	log.infof("a ping flood: the client sent %d, its failure %v; the peer read %d GOAWAY(s), code %d", run.final.sent_code, run.final.failure, peer.goaways, peer.goaway_code)
	testing.expect_value(t, run.final.sent_code, u32(async.H2_Error_Code.Enhance_Your_Calm))
	if peer.goaways > 0 {
		testing.expect_value(t, peer.goaway_code, u32(async.H2_Error_Code.Enhance_Your_Calm))
	}
	h2c_fetch_free(f)
}

// A gRPC-style end: a head, DATA, trailers with END_STREAM, then
// RST_STREAM(NO_ERROR) while the client still uploads (RFC 9113 section
// 8.1). The client delivers the status, the body and the trailers as a
// success, and the connection takes the next request.
@(test)
h2_client_takes_trailers_then_reset_no_error :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	upload := make([]u8, 4 << 20, context.temp_allocator)
	peer := H2C_Script{mode = .Trailers_Then_Reset}
	run: H2C_Script_Run
	h2c_script_run(t, &peer, &run, upload, true)
	f := &run.first
	testing.expectf(t, f.done && f.error == nil && f.end == .EOF, "the exchange: %v %v", f.end, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expect_value(t, string(f.body[:]), "ok")
	testing.expect_value(t, h2c_header(f.response_trail[:], "grpc-status"), "0")
	second := &run.second
	testing.expectf(t, second.done && second.error == nil && second.status == 200, "the next request: %v %v", second.end, second.failure)
	testing.expect_value(t, peer.requests, 2)
	h2c_fetch_free(f)
	h2c_fetch_free(second)
}

// A server that goes on sending on a stream whose response it ended, while
// the client still uploads on it, costs the client nothing: the response is
// delivered as it was, the extra frames are a stream error at most (RFC 9113
// section 5.1), never a connection error or a use of the destroyed exchange,
// and the connection takes the next request.
@(test)
h2_client_survives_frames_after_the_response_ended :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	upload := make([]u8, 4 << 20, context.temp_allocator)
	peer := H2C_Script{mode = .Extra_After_End}
	run: H2C_Script_Run
	h2c_script_run(t, &peer, &run, upload, true)
	f := &run.first
	testing.expectf(t, f.done && f.error == nil && f.end == .EOF, "the exchange: %v %v", f.end, f.failure)
	testing.expect_value(t, f.status, 200)
	testing.expect_value(t, len(f.body), 0)
	second := &run.second
	testing.expectf(t, second.done && second.error == nil && second.status == 200, "the next request: %v %v", second.end, second.failure)
	testing.expect_value(t, peer.goaway_code, u32(0))
	h2c_fetch_free(f)
	h2c_fetch_free(second)
}

// A 100 (Continue) and then the connection's end: the head fails at once
// with the peer's end (.EOF, Peer_Closed in docs/errors.md row 12), not at
// head_timeout, and no head is delivered. The exchange has no deadline of
// its own and the dial's is a minute: a client that missed the end waits
// past h2c_run's 30 s hang guard, so the end's .EOF is the claim, not the
// time.
@(test)
h2_client_fails_promptly_when_the_peer_closes_after_a_100 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := H2C_Script{mode = .Continue_Then_Close}
	run: H2C_Script_Run
	start := time.tick_now()
	h2c_script_run(t, &peer, &run, nil, false, dial_timeout = time.Minute)
	elapsed := time.tick_since(start)
	f := &run.first
	log.infof("the exchange failed after %v: %v %v", elapsed, f.end, f.failure)
	testing.expectf(t, f.done && !f.headed && f.end == .EOF && f.status == 0, "the exchange: %v %v %d", f.end, f.failure, f.status)
	h2c_fetch_free(f)
}

// A server that never acknowledges the client's SETTINGS: after
// settings_timeout the client ends the connection with SETTINGS_TIMEOUT
// (RFC 9113 section 6.5.3), and the exchange fails. The GOAWAY's code is the
// cause; the rule acting in its time is the claim too, so the bound stays,
// ten times settings_timeout.
@(test)
h2_client_settings_ack_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := H2C_Script{mode = .No_Settings_Ack}
	run: H2C_Script_Run
	start := time.tick_now()
	h2c_script_run(t, &peer, &run, nil, false, {settings_timeout = time.Second})
	elapsed := time.tick_since(start)
	f := &run.first
	testing.expectf(t, f.done && (f.error != nil || f.begin_error != nil), "the exchange: %v %v", f.end, f.failure)
	testing.expect_value(t, peer.goaway_code, u32(4))
	testing.expectf(t, elapsed >= time.Second && elapsed < 10 * time.Second, "the connection ended after %v", elapsed)
	h2c_fetch_free(f)
}

// A server that answers the prior-knowledge preface in HTTP/1.1 sends no
// SETTINGS: an invalid preface, a PROTOCOL_ERROR (RFC 9113 section 3.4). The
// exchange fails at once instead of waiting for a response. Its begin is
// .Pending until the client's first pass; when that pass already finds the
// answer in the socket, the client fails and finishes before the exchange
// could begin, and the connection's failure is the exchange's. The
// PROTOCOL_ERROR is the cause; a client that waited for a response instead
// would wait past h2c_run's 30 s hang guard (the dial's deadline is a
// minute).
@(test)
h2_client_fails_on_an_http1_answer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := H2C_Script{mode = .Http1}
	run: H2C_Script_Run
	start := time.tick_now()
	h2c_script_run(t, &peer, &run, nil, false, dial_timeout = time.Minute)
	elapsed := time.tick_since(start)
	f := &run.first
	protocol_failed := async.Error(net.Connection_Error.Protocol_Failed)
	if f.done {
		testing.expectf(t, f.error == protocol_failed || f.begin_error == protocol_failed, "the exchange: %v %v %v", f.begin_error, f.end, f.failure)
	} else {
		testing.expectf(t, !f.begun, "the exchange began and never ended: %v %v", f.end, f.failure)
	}
	testing.expect_value(t, run.final.failure, protocol_failed)
	testing.expect_value(t, peer.goaway_code, u32(1))
	log.infof("the exchange failed after %v", elapsed)
	h2c_fetch_free(f)
}

// A server that takes one stream at a time (SETTINGS_MAX_CONCURRENT_STREAMS
// 1): once its SETTINGS arrived (the first exchange ended), three exchanges
// begun at once never have more than one stream open (RFC 9113 section
// 5.1.2), wait their turn on the one connection, and all complete. Before
// the server's SETTINGS the client may open streams freely, as the RFC
// allows, so the first exchange runs alone.
@(test)
h2_client_honours_a_concurrency_limit_of_one :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	peer := H2C_Script{mode = .Limit_One}
	fetches: [4]H2C_Fetch
	h2c_script_fetches(t, &peer, fetches[:], later = 1)
	for &f, i in fetches {
		testing.expectf(t, f.done && f.error == nil && f.status == 200, "exchange %d: %v %v %d", i, f.end, f.failure, f.status)
		h2c_fetch_free(&f)
	}
	testing.expect_value(t, peer.requests, 4)
	testing.expect_value(t, peer.max_open, 1)
	testing.expect_value(t, peer.resets, 0)
}

H2C_Shutdown :: struct {
	fetch:    H2C_Fetch,
	// Zero: h2_client_shutdown with no deadline.
	deadline: time.Duration,
	shut:     bool,
	error:    async.Error,
}

// Begins the fetch, then shuts the client down while it is in flight.
h2c_shutdown_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Shutdown)h.user
	done := h2c_fetch_step(h, &s.fetch)
	if s.fetch.begun && !s.shut {
		s.shut = true
		deadline: async.Deadline
		if s.deadline > 0 {
			deadline = async.deadline_after(h.r, s.deadline)
		}
		s.error = async.h2_client_shutdown(&h.client, deadline)
		done = h2c_fetch_step(h, &s.fetch)
	}
	return done
}

// h2_client_shutdown with an exchange in flight (RFC 9113 section 6.8):
// GOAWAY(NO_ERROR) goes out and the exchange still completes; with a
// deadline and a server that never answers, the exchange is reset with
// CANCEL at the deadline and fails .Deadline_Exceeded. That reset is the
// shutdown deadline's alone (the exchange has no deadline, the dial's is a
// minute, and settings_timeout would end the connection with a GOAWAY of its
// own instead); h2c_run's 30 s is the hang guard.
@(test)
h2_client_shutdown_lets_an_open_exchange_finish :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	for deadline in ([2]time.Duration{0, 300 * time.Millisecond}) {
		r: async.Runtime
		h2c_runtime(&r)
		listener, port := loopback_listener()
		peer := H2C_Script{mode = .Limit_One if deadline == 0 else .No_Settings_Ack, listener = listener}
		peer.worker = thread.create_and_start_with_poly_data(&peer, h2c_script_serve)
		run := H2C_Shutdown{deadline = deadline}
		h2c_fetch_init(&run.fetch, .GET, fmt.tprintf("http://127.0.0.1:%d/script", port))
		client := new(H2C, runtime.heap_allocator())
		client.dial_timeout = time.Minute
		start := time.tick_now()
		h2c_run(t, &r, client, port, {}, h2c_shutdown_step, &run)
		elapsed := time.tick_since(start)
		log.infof("%v: the shutdown took %v", deadline, elapsed)
		thread.join(peer.worker)
		thread.destroy(peer.worker)
		net.close(listener)
		end_runtime(t, &r)
		free(client, runtime.heap_allocator())

		f := &run.fetch
		testing.expectf(t, run.error == nil, "shutdown: %v", run.error)
		testing.expectf(t, peer.goaways >= 1 && peer.goaway_code == 0, "%v: GOAWAY %d code %d", deadline, peer.goaways, peer.goaway_code)
		if deadline == 0 {
			testing.expectf(t, f.done && f.error == nil && f.status == 200, "the exchange: %v %v %d", f.end, f.failure, f.status)
			testing.expect_value(t, peer.resets, 0)
		} else {
			testing.expectf(t, f.done && f.error == .Deadline_Exceeded, "the exchange: %v %v", f.end, f.failure)
			testing.expect(t, peer.resets == 1 && peer.reset_code == 8, "the exchange was not reset with CANCEL")
		}
		h2c_fetch_free(f)
	}
}

// An extended CONNECT needs the server's SETTINGS_ENABLE_CONNECT_PROTOCOL
// (RFC 8441 section 3): against a server that did not send it,
// h2_tunnel_open is .Unsupported_Operation and no CONNECT goes out. A
// connection that ends before the server's SETTINGS arrived, while
// h2_tunnel_open is .Pending on them, does not leave the caller waiting: the
// client fails at once with the peer's end and its task retires. The end
// reaches the client as an EOF, as a reset on its read, or as a broken pipe
// on its preface write, whichever the kernel reports first. A client left
// waiting sleeps until its dial's deadline, a minute here, past h2c_run's
// 30 s hang guard.
@(test)
h2_client_tunnel_open_without_the_server_setting :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	{
		r: async.Runtime
		h2e_runtime(&r)
		app: H2E_App
		h2e_app_start(&app, &r, {})
		s: H2C_Lone
		s.local.echoed = make([dynamic]u8, runtime.heap_allocator())
		client := new(H2C, runtime.heap_allocator())
		h2c_run(t, &r, client, app.port, {}, h2c_lone_step, &s, 10 * time.Second)
		h2e_app_stop(t, &app)
		end_runtime(t, &r)
		testing.expectf(t, s.local.done && s.local.open_err == .Unsupported_Operation, "tunnel: %v", s.local.open_err)
		testing.expect_value(t, int(app.handled), 0)
		delete(s.local.echoed)
		free(client, runtime.heap_allocator())
	}
	{
		r: async.Runtime
		h2c_runtime(&r)
		listener, port := loopback_listener()
		peer := H2C_Script{mode = .Close_At_Once, listener = listener}
		peer.worker = thread.create_and_start_with_poly_data(&peer, h2c_script_serve)
		s: H2C_Lone
		s.local.echoed = make([dynamic]u8, runtime.heap_allocator())
		client := new(H2C, runtime.heap_allocator())
		client.dial_timeout = time.Minute
		start := time.tick_now()
		h2c_run(t, &r, client, port, {}, h2c_lone_step, &s, 30 * time.Second)
		elapsed := time.tick_since(start)
		thread.join(peer.worker)
		thread.destroy(peer.worker)
		net.close(listener)
		end_runtime(t, &r)
		log.infof("the client retired after %v: %v", elapsed, client.final.failure)
		testing.expectf(t, !s.local.opened, "the tunnel opened")
		peer_ended := client.final.failure == .EOF || client.final.failure == net.TCP_Recv_Error.Connection_Closed || client.final.failure == net.TCP_Send_Error.Connection_Closed
		testing.expectf(t, peer_ended, "the client retired with %v, not the peer's end", client.final.failure)
		delete(s.local.echoed)
		free(client, runtime.heap_allocator())
	}
}

// A server that changes SETTINGS_MAX_CONCURRENT_STREAMS mid-connection
// (RFC 9113 section 6.5.2): raised from 1 to 3, the three exchanges begun
// afterwards go out together; lowered from 3 to 1, they go one at a time.
// Never more than the limit in force, and every exchange completes.
@(test)
h2_client_follows_a_concurrency_limit_the_server_changes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	for sample in ([2][2]u32{{1, 3}, {3, 1}}) {
		peer := H2C_Script{mode = .Limit_One, limit = sample[0], change_to = sample[1]}
		fetches: [4]H2C_Fetch
		h2c_script_fetches(t, &peer, fetches[:], later = 1)
		for &f, i in fetches {
			testing.expectf(t, f.done && f.error == nil && f.status == 200, "%v, exchange %d: %v %v %d", sample, i, f.end, f.failure, f.status)
			h2c_fetch_free(&f)
		}
		testing.expect_value(t, peer.requests, 4)
		testing.expectf(t, peer.max_changed == int(sample[1]), "%v: %d open at once after the change", sample, peer.max_changed)
		testing.expect_value(t, peer.resets, 0)
	}
}

// The client's request trailers queued behind a body that the server's
// 16 KiB stream window holds back: the whole 100000-octet body reaches the
// handler, then the trailers, with no stall (RFC 9113 section 6.9.1: only
// DATA is flow controlled).
@(test)
h2_client_sends_trailers_after_a_body_held_by_the_window :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	limits := async.H2_SERVER_DEFAULT_LIMITS
	limits.stream_receive_window_bytes, limits.stream_receive_window_max_bytes = 16384, 16384
	h2e_app_start(&app, &r, {limits = limits})
	upload := make([]u8, H2E_UPLOAD, context.temp_allocator)
	run: H2C_Script_Run
	h2c_fetch_init(&run.first, .POST, fmt.tprintf("http://127.0.0.1:%d/trailers-in", app.port))
	run.first.upload = upload
	run.first.content_length = -1
	run.first.trailers = []http.Header{{"x-checksum", "abc"}}
	h2c_fetch_init(&run.second, .GET, "")
	client := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, client, app.port, {}, h2c_script_step, &run)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	f := &run.first
	testing.expectf(t, f.done && f.error == nil && f.status == 204, "the exchange: %v %v %d", f.end, f.failure, f.status)
	testing.expect_value(t, app.trailers_body, H2E_UPLOAD)
	testing.expect_value(t, app.trailers_in_n, 1)
	testing.expect_value(t, app.trailers_in[0], http.Header{"x-checksum", "abc"})
	h2c_fetch_free(f)
	h2c_fetch_free(&run.second)
	free(client, runtime.heap_allocator())
}

// The client's write bounds during an upload (the server side is pinned by
// http2_blocked_test.odin): against a server that stops reading, the
// upload's write stalls and the exchange fails .Deadline_Exceeded once it
// made no progress for the client's close timeout (10 s); against a server
// that resets the TCP connection mid-upload, the exchange fails at once.
// Neither leaves the caller waiting for its own deadline. Told by the
// failure, not the time: the reset's is the peer's, the stall's
// .Deadline_Exceeded, no earlier than the close timeout; the dial's deadline
// is two minutes, so no other bound ends either first, and h2c_run's 60 s is
// the hang guard.
@(test)
h2_client_bounds_a_stalled_or_reset_upload :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	upload := make([]u8, 64 << 20, context.temp_allocator)
	for mode in ([2]H2C_Script_Mode{.Reset_Mid_Upload, .Stop_Reading}) {
		r: async.Runtime
		h2c_runtime(&r)
		listener, port := loopback_listener()
		peer := new(H2C_Script, runtime.heap_allocator())
		peer^ = {mode = mode, listener = listener}
		peer.worker = thread.create_and_start_with_poly_data(peer, h2c_script_serve)
		run: H2C_Script_Run
		h2c_fetch_init(&run.first, .POST, fmt.tprintf("http://127.0.0.1:%d/upload", port))
		run.first.upload = upload
		run.first.content_length = i64(len(upload))
		h2c_fetch_init(&run.second, .GET, "")
		client := new(H2C, runtime.heap_allocator())
		client.dial_timeout = 2 * time.Minute
		start := time.tick_now()
		h2c_run(t, &r, client, port, {}, h2c_script_step, &run, 60 * time.Second)
		elapsed := time.tick_since(start)
		sync.atomic_store(&peer.stop, true)
		thread.join(peer.worker)
		thread.destroy(peer.worker)
		net.close(listener)
		end_runtime(t, &r)

		f := &run.first
		log.infof("%v: the upload ended %v after %d of %d octets: %v %v", mode, elapsed, f.uploaded, len(upload), f.end, f.failure)
		testing.expectf(t, f.done && f.error != nil && !f.finished, "%v: the exchange: %v %v", mode, f.end, f.failure)
		if mode == .Stop_Reading {
			testing.expectf(t, f.error == .Deadline_Exceeded, "%v: %v", mode, f.error)
			testing.expectf(t, elapsed >= 9 * time.Second, "%v: ended after %v", mode, elapsed)
		} else {
			// The reset's own failure, not a timeout's: waiting would end
			// .Deadline_Exceeded at the close timeout or later.
			testing.expectf(t, f.error != .Deadline_Exceeded, "%v: %v after %v", mode, f.error, elapsed)
		}
		h2c_fetch_free(f)
		h2c_fetch_free(&run.second)
		free(client, runtime.heap_allocator())
		free(peer, runtime.heap_allocator())
	}
}

H2C_Overlong :: struct {
	x:           async.H2_Exchange,
	request:     http.Request,
	begun:       bool,
	wrote:       int,
	over_error:  async.Error,
	over_tried:  bool,
	cancelled:   bool,
	second:      H2C_Fetch,
}

// Writes "abc" under content-length 3, then one octet more, then cancels the
// exchange and fetches second on the same connection.
h2c_overlong_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Overlong)h.user
	if !s.begun {
		if error := async.h2_exchange_begin(&h.client, &s.x, &s.request, 3); error != nil {
			return error != .Pending && h2c_fetch_step(h, &s.second)
		}
		s.begun = true
	}
	for s.wrote < 3 {
		body := "abc"
		n, error := async.h2_exchange_write(&s.x, transmute([]u8)body[s.wrote:])
		s.wrote += n
		if error != nil || n == 0 {
			return false
		}
	}
	if !s.over_tried {
		n, error := async.h2_exchange_write(&s.x, transmute([]u8)string("d"))
		if error == .Pending {
			return false
		}
		s.over_tried = true
		s.over_error = error
		s.wrote += n
	}
	if !s.cancelled {
		s.cancelled = true
		async.h2_exchange_cancel(&s.x)
		async.h2_exchange_destroy(&s.x)
	}
	return h2c_fetch_step(h, &s.second)
}

// A request body longer than its declared content-length (RFC 9113 section
// 8.1.1) never reaches the wire: the write past it is refused, the server
// sees the three declared octets at most, and the connection takes the next
// request.
@(test)
h2_client_refuses_a_body_past_its_content_length :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2c_runtime(&r)
	listener, port := loopback_listener()
	peer := H2C_Script{mode = .Limit_One, listener = listener}
	peer.worker = thread.create_and_start_with_poly_data(&peer, h2c_script_serve)
	s: H2C_Overlong
	url := fmt.tprintf("http://127.0.0.1:%d/script", port)
	s.request = {method = .POST, url = url}
	h2c_fetch_init(&s.second, .GET, url)
	client := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, client, port, {}, h2c_overlong_step, &s)
	thread.join(peer.worker)
	thread.destroy(peer.worker)
	net.close(listener)
	end_runtime(t, &r)

	testing.expectf(t, s.over_tried && s.over_error != nil && s.wrote == 3, "the overlong write: %v, %d octets", s.over_error, s.wrote)
	testing.expectf(t, peer.uploaded <= 3, "%d octets reached the server", peer.uploaded)
	f := &s.second
	testing.expectf(t, f.done && f.error == nil && f.status == 200, "the next request: %v %v %d", f.end, f.failure, f.status)
	h2c_fetch_free(f)
	free(client, runtime.heap_allocator())
}

H2C_Duplex :: struct {
	x:       async.H2_Exchange,
	request: http.Request,
	begun:   bool,
	headed:  bool,
	round:   int,
	sent:    bool,
	finished: bool,
	echoed:  [dynamic]u8,
	want:    int,
	ended:   bool,
	error:   async.Error,
	status:  int,
}

H2C_DUPLEX_ROUNDS :: 5

// Writes piece n only once the echo of piece n - 1 came back, then finishes
// and reads the response to its end.
h2c_duplex_step :: proc(h: ^H2C) -> bool {
	s := cast(^H2C_Duplex)h.user
	if !s.begun {
		if error := async.h2_exchange_begin(&h.client, &s.x, &s.request, -1); error != nil {
			if error == .Pending {
				return false
			}
			s.error, s.ended = error, true
			return true
		}
		s.begun = true
	}
	for !s.ended {
		if s.round < H2C_DUPLEX_ROUNDS && !s.sent {
			piece := fmt.tprintf("piece %d;", s.round)
			n, error := async.h2_exchange_write(&s.x, transmute([]u8)piece)
			if error == .Pending || (error == nil && n == 0) {
				return false
			}
			if error != nil || n != len(piece) {
				s.error, s.ended = error, true
				break
			}
			s.sent = true
			s.want += n
		}
		if s.round == H2C_DUPLEX_ROUNDS - 1 && s.sent && !s.finished {
			finished := async.h2_exchange_finish(&s.x)
			if finished == .Pending {
				return false
			}
			if finished != nil {
				s.error, s.ended = finished, true
				break
			}
			s.finished = true
		}
		if !s.headed {
			response, error := async.h2_exchange_head(&s.x)
			if error == .Pending {
				return false
			}
			if error != nil {
				s.error, s.ended = error, true
				break
			}
			s.headed, s.status = true, response.status
		}
		buffer: [256]u8
		n, error := async.h2_exchange_read(&s.x, buffer[:])
		if n > 0 {
			append(&s.echoed, ..buffer[:n])
			if s.sent && len(s.echoed) >= s.want {
				s.round += 1
				s.sent = false
			}
			continue
		}
		if error == .Pending {
			return false
		}
		if error != .EOF {
			s.error = error
		}
		s.ended = true
	}
	async.h2_exchange_destroy(&s.x)
	return true
}

// A full-duplex exchange (RFC 9113 section 8.1: the response may begin
// before the request ends): the server streams back each piece of the
// request body as it arrives, and the client sends piece n only after it
// read the echo of piece n - 1. Neither side waits for the other's end, so
// the lock-step completes instead of deadlocking.
@(test)
h2_client_runs_a_full_duplex_exchange :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	s: H2C_Duplex
	s.request = {method = .POST, url = fmt.tprintf("http://127.0.0.1:%d/duplex", app.port)}
	s.echoed = make([dynamic]u8, runtime.heap_allocator())
	client := new(H2C, runtime.heap_allocator())
	h2c_run(t, &r, client, app.port, {}, h2c_duplex_step, &s)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	testing.expectf(t, s.ended && s.error == nil && s.status == 200, "the exchange: %v %d", s.error, s.status)
	testing.expect_value(t, s.round, H2C_DUPLEX_ROUNDS)
	testing.expect_value(t, string(s.echoed[:]), "piece 0;piece 1;piece 2;piece 3;piece 4;")
	delete(s.echoed)
	free(client, runtime.heap_allocator())
}
