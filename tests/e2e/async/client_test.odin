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
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import http3 "shared:async/http/v3"

UC_MAX_CLIENTS :: 4

// The deadline of an exchange whose outcome is not about time: a hang guard
// only, which must not end an exchange that is merely starved of CPU.
// Budget: alone under the address sanitizer the slowest such HTTP/3
// exchange (client_picks_the_protocol's POST /echo, its QUIC handshake
// included) takes 1.1 s, nearly all of it CPU on the client's and the
// server's workers. With three sanitized e2e suites at once on a 10-core
// host a runnable thread got as little as 5 % of a core (a spinning probe's
// CPU time over each half second of wall time), so that exchange may take
// 22 s. A GET or HEAD a client may also send over TCP has half of its
// deadline for HTTP/3 (client_h3_attempt_deadline): twice that, rounded up.
// It bounds the server's TLS handshakes in these tests too (us_tls): the four
// handshakes of server_request_peer_names_the_client_certificate, client
// certificates included, take 0.8 s alone on one client task, and the
// server's default ten seconds ended one with .Deadline_Exceeded there.
UC_GUARD :: 45 * time.Second

UC_Job :: struct {
	client:   int,
	method:   async.HTTP_Method,
	path:     string,
	body:     []u8,
	// The exchange's deadline; zero is 15 seconds, negative none (the
	// client's default: CLIENT_DEFAULT_TIMEOUT until the head). unbounded:
	// CLIENT_NO_DEADLINE.
	timeout:  time.Duration,
	unbounded: bool,
	// Above zero: the body is read at most this many octets a second.
	pace:     int,
	// Above zero: the job begins only once job after - 1 is done, and
	// UC_Runner.gap after that.
	after:    int,
	// Above zero: the job reads its response body only once job
	// read_after - 1 is done (its head and the rest still proceed).
	read_after: int,
	// Above zero: the job begins only this long after the run began (and
	// after its after job, gap included).
	delay:    time.Duration,
	// Request trailers client_exchange_finish sends.
	trailers: []async.HTTP_Header,
	// Request header fields.
	headers:  []async.HTTP_Header,
	ready_at: async.Deadline,
	// Progress.
	request:  async.HTTP_Request,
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
	// The head's content_length and coding.
	length:   i64,
	coding:   async.Coding,
	protocol: async.Protocol,
	bound:    bool,
	received: [dynamic]u8,
	// len(received), stored atomically for another thread.
	received_count: int,
	error:    async.Error,
	// client_exchange_failure, and client_exchange_fallback_failure.
	failure:  async.Error,
	fallback: async.Error,
	// client_exchange_peer_code and client_exchange_not_processed at the end.
	peer_code:     u64,
	not_processed: bool,
	// client_exchange_sent right after the begin and at the end (before the
	// destroy), and whether the samples taken while the head was awaited and
	// once it arrived ever showed the request on the wire, and the response
	// started.
	sent_begin:  [2]bool,
	sent_end:    [2]bool,
	saw_wire:    bool,
	saw_started: bool,
	// client_exchange_trailers at the end: how many, and the first as
	// "name: value".
	trailer_count: int,
	trailer_text:  [96]u8,
	trailer_len:   int,
	// The response's x-padded value, and whether it had one.
	padded:        [64]u8,
	padded_len:    int,
	padded_seen:   bool,
	// The response's set-cookie values, in order, each as its own field.
	set_cookies:      [4][16]u8,
	set_cookie_lens:  [4]int,
	set_cookie_count: int,
}

// Samples client_exchange_sent in the states a caller can see it in.
uc_sample :: proc(j: ^UC_Job) {
	on_wire, started := async.client_exchange_sent(&j.x)
	if on_wire && !started {
		j.saw_wire = true
	}
	if started {
		j.saw_started = true
	}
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
	// How long uc_run waits for the task; zero is 120 s.
	limit:       time.Duration,
	done:        sync.Sema,
}

uc_dial :: proc(port: int, roots: ^async.Cert_Pool) -> async.Dial_Config {
	return {host = "127.0.0.1", port = port, tls = async.Dial_TLS{server_name = "synthetic.invalid", root_cas = roots}}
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
	assert(async.spawn(r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, run.limit if run.limit > 0 else 120 * time.Second)
	testing.expect(t, finished, "the client task finished")
	if !finished {
		_ = async.cancel(r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	}

	return testing.expectf(t, run.begin_error == nil, "client_begin: %v", run.begin_error)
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
			if error := async.client_begin(&run.clients[i], &run.task, config); error != nil {
				run.begin_error = error
				return .Done
			}
		}
	}
	all := true
	for &j in run.jobs {
		if !j.done && (j.after > 0 || j.delay > 0) && !j.begun {
			if j.after > 0 && !run.jobs[j.after - 1].done {
				all = false
				continue
			}
			if j.ready_at == {} {
				j.ready_at = async.deadline_after(run.r, (run.gap if j.after > 0 else 0) + j.delay)
			}
			if async.sleep_until_earlier(run.r, j.ready_at) == .Pending {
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
			method  = j.method,
			url     = fmt.bprintf(j.url[:], "%s:%d%s", base, run.port, j.path),
			headers = j.headers,
		}
		length := i64(len(j.body)) if j.method == .POST else -1
		timeout := j.timeout if j.timeout > 0 else 15 * time.Second
		deadline := async.deadline_after(run.r, timeout)
		if j.timeout < 0 {
			deadline = {}
		}
		if j.unbounded {
			deadline = async.CLIENT_NO_DEADLINE
		}
		if error := async.client_exchange_begin(c, &j.x, &j.request, length, {deadline = deadline}); error != nil {
			j.error = error
			j.done = true
			return
		}
		j.begun = true
		j.began = time.tick_now()
		j.sent_begin[0], j.sent_begin[1] = async.client_exchange_sent(&j.x)
	}
	for j.sent < len(j.body) {
		n, error := async.client_exchange_write(&j.x, j.body[j.sent:])
		if error == .Pending {
			return
		}
		if error != nil {
			uc_end(j, error)
			return
		}
		j.sent += n
	}
	if !j.finished {
		error := async.client_exchange_finish(&j.x, j.trailers)
		if error == .Pending {
			return
		}
		if error != nil {
			uc_end(j, error)
			return
		}
		j.finished = true
	}
	if !j.head {
		head, error := async.client_exchange_head(&j.x)
		if error == .Pending {
			uc_sample(j)
			return
		}
		if error != nil {
			uc_end(j, error)
			return
		}
		j.head = true
		j.status, j.length, j.coding = head.status, head.content_length, head.coding
		for field in head.headers {
			if strings.equal_fold(field.name, "x-padded") {
				j.padded_len = copy(j.padded[:], field.value)
				j.padded_seen = true
			}
			if strings.equal_fold(field.name, "set-cookie") {
				if j.set_cookie_count < len(j.set_cookies) {
					j.set_cookie_lens[j.set_cookie_count] = copy(j.set_cookies[j.set_cookie_count][:], field.value)
				}
				j.set_cookie_count += 1
			}
		}
		uc_sample(j)
	}
	if j.read_after > 0 && !run.jobs[j.read_after - 1].done {
		return
	}
	buffer: [4096]u8
	for {
		if j.pace > 0 {
			allowed := (int(time.tick_since(j.began) / (100 * time.Millisecond)) + 1) * j.pace / 10
			if len(j.received) >= allowed {
				_ = async.sleep_until_earlier(run.r, async.deadline_after(run.r, 100 * time.Millisecond))
				return
			}
		}
		n, error := async.client_exchange_read(&j.x, buffer[:])
		switch error {
		case nil:
			append(&j.received, ..buffer[:n])
			sync.atomic_store(&j.received_count, len(j.received))
			continue
		case .Pending:
			return
		case .EOF:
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
	j.fallback = async.client_exchange_fallback_failure(&j.x)
	j.peer_code = async.client_exchange_peer_code(&j.x)
	j.not_processed = async.client_exchange_not_processed(&j.x)
	j.sent_end[0], j.sent_end[1] = async.client_exchange_sent(&j.x)
	trailers := async.client_exchange_trailers(&j.x)
	j.trailer_count = len(trailers)
	if len(trailers) > 0 {
		text := fmt.bprintf(j.trailer_text[:], "%s: %s", trailers[0].name, trailers[0].value)
		j.trailer_len = len(text)
	}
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
	roots: async.Cert_Pool,
}

uc_site_start :: proc(t: ^testing.T, site: ^UC_Site, r: ^async.Runtime, protocols: bit_set[async.Protocol], http1: async.H1_Server_Config = {}, http2: async.H2_Server_Config = {}) -> bool {
	us_runtime(r)
	if added, roots_error := async.cert_pool_parse(&site.roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	assert(async.h3_pool_init(&site.pool, {}) == nil)
	config := async.Server_Config {
		tls       = us_tls(&site.app),
		protocols = protocols,
		http1     = http1,
		http2     = http2,
	}

	return us_start_shared(t, &site.app, r, config)
}

uc_site_stop :: proc(t: ^testing.T, site: ^UC_Site) {
	us_stop(t, &site.app)
	async.h3_pool_destroy(&site.pool)
	us_end(t, &site.app)
	async.cert_pool_destroy(&site.roots)
}

// Default protocols over TLS take HTTP/2 by ALPN; {.HTTP1} takes HTTP/1.1;
// .HTTP3 goes to the pool first. A GET and a pushed POST body each way.
@(test)
client_picks_the_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial},
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.HTTP3}, h3_pool = &site.pool},
		{dial = dial, protocols = {.HTTP1, .HTTP2, .HTTP3}, h3_pool = &site.pool},
	}
	expected := [?]async.Protocol{.HTTP2, .HTTP1, .HTTP3, .HTTP3}
	body := uc_payload(US_ECHO_BYTES)
	jobs: [len(configs) * 2]UC_Job
	for i in 0 ..< len(configs) {
		jobs[2 * i] = {client = i, method = .GET, path = "/hello", timeout = UC_GUARD}
		jobs[2 * i + 1] = {client = i, method = .POST, path = "/echo", body = body, timeout = UC_GUARD}
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	for &j in jobs {
		want := expected[j.client]
		testing.expectf(t, j.error == nil, "client %d %s: %v %v", j.client, j.path, j.error, j.failure)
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

// A gzip body the client decodes has no known length on any protocol: the
// server's Content-Length counts the coded octets (RFC 9110 section 8.6), so
// the head reports -1 and the coding, as Client_Response documents, and the
// body reads decoded.
@(test)
client_reports_no_length_for_a_decoded_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}, http1 = {decode = {.Gzip}}},
		{dial = dial, protocols = {.HTTP2}, http2 = {decode = {.Gzip}}},
	}
	expected := [?]async.Protocol{.HTTP1, .HTTP2}
	jobs: [len(configs)]UC_Job
	for i in 0 ..< len(configs) {
		jobs[i] = {client = i, method = .GET, path = "/gzip"}
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	for &j in jobs {
		want := expected[j.client]
		testing.expectf(t, j.error == nil, "%v: %v %v", want, j.error, j.failure)
		testing.expectf(t, j.bound && j.protocol == want, "ran on %v (want %v)", j.protocol, want)
		testing.expectf(t, j.status == 200, "%v: status %d", want, j.status)
		testing.expectf(t, j.length == -1, "%v: content_length %d", want, j.length)
		testing.expectf(t, j.coding == .Gzip, "%v: coding %v", want, j.coding)
		testing.expectf(t, string(j.received[:]) == H1_GZIP_TEXT, "%v: body %q", want, string(j.received[:]))
	}
	uc_free(&run)
	uc_site_stop(t, site)
}

// A request field value with SP and HTAB at either end goes out without them
// over each protocol (RFC 9110 section 5.5), where HTTP/2 and HTTP/3 would
// otherwise make it malformed (RFC 9113 section 8.2.1, RFC 9114 section 4.2):
// the server's handler reads "v w", and the client reads the trimmed value of
// the padded field the handler set on its response.
@(test)
client_trims_padded_request_values_on_each_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.HTTP2}},
		{dial = dial, protocols = {.HTTP3}, h3_pool = &site.pool},
	}
	expected := [?]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
	padded := []async.HTTP_Header{{"X-Padded", "\t v w \t"}}
	jobs: [len(configs)]UC_Job
	for i in 0 ..< len(configs) {
		jobs[i] = {client = i, method = .GET, path = "/padded", headers = padded}
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	for &j in jobs {
		want := expected[j.client]
		testing.expectf(t, j.error == nil && j.status == 200, "%v: %v %v %d", want, j.error, j.failure, j.status)
		testing.expectf(t, j.bound && j.protocol == want, "ran on %v (want %v)", j.protocol, want)
		testing.expectf(t, string(j.received[:]) == "[v w]", "%v: the handler read %q", want, string(j.received[:]))
		testing.expectf(t, j.padded_seen && string(j.padded[:j.padded_len]) == "padded value", "%v: the response field %q", want, string(j.padded[:j.padded_len]))
	}
	uc_free(&run)
	uc_site_stop(t, site)
}

// D2-21: Connection: close or keep-alive and Transfer-Encoding: chunked are
// taken out of a request on every protocol rather than refused, as Go does:
// HTTP/2 and HTTP/3 forbid them (RFC 9113 section 8.2.2, RFC 9114 section
// 4.2), and the request runs over each.
@(test)
client_drops_connection_fields_on_each_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.HTTP2}},
		{dial = dial, protocols = {.HTTP3}, h3_pool = &site.pool},
	}
	expected := [?]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
	fields := [][]async.HTTP_Header {
		{{"X-Padded", "v w"}, {"Connection", "close"}},
		{{"X-Padded", "v w"}, {"connection", "keep-alive"}, {"Transfer-Encoding", "chunked"}},
	}
	jobs: [len(configs) * 2]UC_Job
	for i in 0 ..< len(jobs) {
		jobs[i] = {client = i % len(configs), method = .GET, path = "/padded", headers = fields[i / len(configs)]}
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	for &j in jobs {
		want := expected[j.client]
		testing.expectf(t, j.error == nil && j.status == 200, "%v: %v %v %d", want, j.error, j.failure, j.status)
		testing.expectf(t, j.bound && j.protocol == want, "ran on %v (want %v)", j.protocol, want)
		testing.expectf(t, string(j.received[:]) == "[v w]", "%v: the handler read %q", want, string(j.received[:]))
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
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	configs := [?]async.Client_Config{{dial = uc_dial(port, &site.roots), protocols = {.HTTP1, .HTTP2, .HTTP3}, h3_pool = &site.pool}}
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
	testing.expectf(t, get.error == nil && get.status == 200, "the GET fell back: %v %d", get.error, get.status)
	testing.expectf(t, get.bound && get.protocol == .HTTP2, "over TCP, by ALPN HTTP/2: %v", get.protocol)
	testing.expectf(t, string(get.received[:]) == "H2 GET /hello", "answered: %q", string(get.received[:]))
	testing.expectf(t, get.fallback != nil, "HTTP/3's failure is kept: %v", get.fallback)
	post := &jobs[1]
	testing.expectf(t, post.error != nil, "the POST did not fall back: %v", post.error)
	testing.expectf(t, post.protocol == .HTTP3, "it failed on HTTP/3: %v", post.protocol)
	testing.expect_value(t, us_count(&site.app.requests, .HTTP2), 1)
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
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}, max_connections = 2},
		{dial = dial, protocols = {.HTTP2}},
		{dial = dial, protocols = {.HTTP3}, h3_pool = &site.pool},
	}
	expected := [?]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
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
		testing.expectf(t, j.error == nil && j.status == 200, "%s: %v %d", j.path, j.error, j.status)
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
	testing.expect_value(t, us_count(&site.app.requests, .HTTP2), 2)
	testing.expect_value(t, us_count(&site.app.requests, .HTTP3), 1)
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
	requests:    [UC_MAX_CLIENTS]async.HTTP_Request,
	urls:        [UC_MAX_CLIENTS][128]u8,
	xs:          [UC_MAX_CLIENTS]async.Client_Exchange,
	begun:       bool,
	begin_error: async.Error,
	// Cancel: what the exchange's calls returned right after
	// client_exchange_cancel (head, read, write).
	cancel:      bool,
	// Cancel once the head and a body byte arrived (with cancel): how many
	// bytes the read got, and its error when it got none.
	mid:         bool,
	got:         [UC_MAX_CLIENTS]int,
	read_error:  [UC_MAX_CLIENTS]async.Error,
	waiting:     [UC_MAX_CLIENTS]bool,
	cancelled:   [UC_MAX_CLIENTS][3]async.Error,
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
	assert(async.spawn(r, &run.task) == nil)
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
			if error := async.client_begin(&run.clients[i], &run.task, config); error != nil {
				run.begin_error = error
				return .Done
			}
			run.requests[i] = {
				method = .GET,
				url    = fmt.bprintf(run.urls[i][:], "https://synthetic.invalid:%d%s", run.port, run.path),
			}
			deadline := async.deadline_after(run.r, 15 * time.Second)
			if error := async.client_exchange_begin(&run.clients[i], &run.xs[i], &run.requests[i], -1, {deadline = deadline}); error != nil {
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
			if async.client_exchange_finish(x) == .Pending {
				all = false
				continue
			}
			head, error := async.client_exchange_head(x)
			if run.cancel && !run.mid {
				if error == .Pending {
					run.waiting[i] = true
				}
			} else if error == nil {
				run.heads[i] = head
				run.have[i] = true
				if len(head.headers) > 0 {
					text := fmt.bprintf(run.field[i][:], "%s: %s", head.headers[0].name, head.headers[0].value)
					run.field_len[i] = len(text)
				}
			}
		}
		if run.mid && run.have[i] && !run.waiting[i] {
			// Mid-response: the head arrived; cancel once a body byte did too.
			buffer: [16]u8
			n, error := async.client_exchange_read(x, buffer[:])
			if n > 0 {
				run.got[i] = n
				run.waiting[i] = true
			} else if error != .Pending {
				run.read_error[i] = error
				run.waiting[i] = true
			}
		}
		if run.cancel && run.waiting[i] {
			async.client_exchange_cancel(x)
			buffer: [16]u8
			_, head := async.client_exchange_head(x)
			_, read := async.client_exchange_read(x, buffer[:])
			_, write := async.client_exchange_write(x, buffer[:])
			run.cancelled[i] = {head, read, write}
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
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.HTTP2}},
		{dial = dial, protocols = {.HTTP3}, h3_pool = &site.pool},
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
	testing.expectf(t, run.begin_error == nil, "begin: %v", run.begin_error)
	for config, i in configs {
		cancelled := async.Error(.Host_Cancelled)
		want := [3]async.Error{cancelled, cancelled, cancelled}
		testing.expectf(t, run.cancelled[i] == want, "%v: head, read, write after cancel: %v", config.protocols, run.cancelled[i])
	}
	uc_site_stop(t, site)
}

// client_exchange_cancel in the middle of a response (the head and five of a
// hundred body bytes arrived) on each protocol: a later head, read or write
// returns .Cancelled at once (docs/errors.md row 13), and the exchange's destroy and
// the client's free everything, tracked through one allocator. The server sees
// its request reset, not closed.
@(test)
client_cancel_mid_response_frees_everything :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		uc_site_stop(t, site)
		return
	}
	pool := new(async.H3_Pool, runtime.heap_allocator())
	defer free(pool, runtime.heap_allocator())
	assert(async.h3_pool_init(pool, {allocator = allocator}) == nil)
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}, http1 = {allocator = allocator}, allocator = allocator},
		{dial = dial, protocols = {.HTTP2}, allocator = allocator},
		{dial = dial, protocols = {.HTTP3}, h3_pool = pool, allocator = allocator},
	}
	run := new(UC_Probe, runtime.heap_allocator())
	defer free(run, runtime.heap_allocator())
	run.port, run.path, run.configs, run.cancel, run.mid = port, "/part", configs[:], true, true
	uc_probe_spawn(run, &r)
	finished := sync.sema_wait_with_timeout(&run.done, 30 * time.Second)
	testing.expect(t, finished, "the client task finished")
	if !finished {
		_ = async.cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	}
	testing.expectf(t, run.begin_error == nil, "begin: %v", run.begin_error)
	for config, i in configs {
		testing.expectf(t, run.got[i] > 0, "%v: body bytes before the cancel: %d (read: %v)", config.protocols, run.got[i], run.read_error[i])
		testing.expectf(t, run.cancelled[i][0] == .Host_Cancelled, "%v: head after cancel: %v", config.protocols, run.cancelled[i][0])
		testing.expectf(t, run.cancelled[i][1] == .Host_Cancelled, "%v: read after cancel: %v", config.protocols, run.cancelled[i][1])
		testing.expectf(t, run.cancelled[i][2] == .Host_Cancelled, "%v: write after cancel: %v", config.protocols, run.cancelled[i][2])
	}
	testing.expect_value(t, async.h3_pool_destroy(pool), nil)
	sync.mutex_lock(&track.mutex)
	left := len(track.allocation_map)
	sync.mutex_unlock(&track.mutex)
	testing.expectf(t, left == 0, "%d allocations left after the exchanges were destroyed", left)
	uc_site_stop(t, site)
	for p in async.Protocol {
		testing.expectf(t, us_count(&site.app.requests, p) == 1, "%v: one request (%d)", p, us_count(&site.app.requests, p))
		testing.expectf(t, us_count(&site.app.resets, p) == 1, "%v: the cancel reset it (%d)", p, us_count(&site.app.resets, p))
	}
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
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		uc_site_stop(t, site)
		return
	}
	pool := new(async.H3_Pool, runtime.heap_allocator())
	defer free(pool, runtime.heap_allocator())
	assert(async.h3_pool_init(pool, {allocator = allocator}) == nil)
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}, http1 = {allocator = allocator}, allocator = allocator},
		{dial = dial, protocols = {.HTTP2}, allocator = allocator},
		{dial = dial, protocols = {.HTTP3}, h3_pool = pool, allocator = allocator},
	}
	run := new(UC_Probe, runtime.heap_allocator())
	defer free(run, runtime.heap_allocator())
	run.port, run.path, run.configs, run.track = port, "/hello", configs[:], &track
	uc_probe_spawn(run, &r)
	testing.expect(t, sync.sema_wait_with_timeout(&run.heads_in, 30 * time.Second), "every head arrived")
	_ = async.cancel(&r, &run.task)
	testing.expect(t, sync.sema_wait_with_timeout(&run.done, 30 * time.Second), "the client task finished")
	testing.expectf(t, run.begin_error == nil, "begin: %v", run.begin_error)
	for config, i in configs {
		testing.expectf(t, run.have[i], "%v: a head", config.protocols)
		testing.expectf(t, run.live[i], "%v: the head's fields are live after client_destroy", config.protocols)
		testing.expectf(t, run.same[i], "%v: and read as they did (%s)", config.protocols, string(run.field[i][:run.field_len[i]]))
	}
	testing.expect_value(t, async.h3_pool_destroy(pool), nil)
	sync.mutex_lock(&track.mutex)
	left := len(track.allocation_map)
	sync.mutex_unlock(&track.mutex)
	testing.expectf(t, left == 0, "%d allocations left after every exchange was destroyed", left)
	uc_site_stop(t, site)
}

// The server sends GOAWAY with its answer to /goaway while /hold stays open on
// the same connection, which therefore drains for 30 seconds. The client
// dials a new connection for the requests after the GOAWAY instead of leaving
// them queued until the draining one is gone (30 s).
@(test)
client_dials_past_a_goaway :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	// response_timeout: /hold would otherwise be reset after 5 s, before the drain.
	h2e_app_start(&app, &r, {response_timeout = time.Minute})
	// The drain is long enough that waiting for it is unmistakable: a request
	// queued behind the draining connection would take 30 s, one that dials
	// takes milliseconds; the bound below is a hang guard that excludes the
	// first, and two connections are asserted as the cause.
	app.goaway_drain = 30 * time.Second
	configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = app.port}, protocols = {.HTTP2}}}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/hold", timeout = time.Minute},
		{client = 0, method = .GET, path = "/goaway", timeout = time.Minute},
		{client = 0, method = .GET, path = "/hello", timeout = time.Minute, after = 2},
		{client = 0, method = .GET, path = "/hello", timeout = time.Minute, after = 2},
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
	// /hold ends when the 30 s drain deadline resets it.
	for &j, i in jobs[1:] {
		took := time.tick_diff(j.began, j.ended)
		testing.expectf(t, j.error == nil && j.status == 200, "request %d: %v %d (%v)", i, j.error, j.status, j.failure)
		testing.expectf(t, string(j.received[:]) == "hello\n", "request %d: %q", i, string(j.received[:]))
		testing.expectf(t, took < 15 * time.Second, "request %d took %v", i, took)
	}
	uc_free(&run)
	sync.lock(&app.mu)
	conns := app.conn_count
	sync.unlock(&app.mu)
	testing.expectf(t, conns >= 2, "connections: %d", conns)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// A server that takes one stream at a time (SETTINGS_MAX_CONCURRENT_STREAMS
// 1): five requests begun at once on a client allowed several connections
// wait their turn on the one HTTP/2 connection, which is merely full, instead
// of dialing another (RFC 9113 section 9.1: a client SHOULD NOT open more than
// one HTTP/2 connection to a host and port). An opt-in extra dial is on
// docs/roadmap.md.
@(test)
client_waits_on_a_full_http2_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	limits := async.H2_SERVER_DEFAULT_LIMITS
	limits.streams = 1
	h2e_app_start(&app, &r, {limits = limits})
	configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = app.port}, protocols = {.HTTP2}, max_connections = 4}}
	jobs: [6]UC_Job
	for &j, i in jobs {
		j = {client = 0, method = .GET, path = "/hello", timeout = 10 * time.Second, after = 1 if i > 0 else 0}
	}
	run := UC_Runner {
		port      = app.port,
		configs   = configs[:],
		jobs      = jobs[:],
		cleartext = true,
	}
	uc_run(t, &run, &r)
	for &j, i in jobs {
		testing.expectf(t, j.error == nil && j.status == 200, "request %d: %v %d (%v)", i, j.error, j.status, j.failure)
	}
	uc_free(&run)
	sync.lock(&app.mu)
	conns := app.conn_count
	sync.unlock(&app.mu)
	testing.expect_value(t, conns, 1)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// A server that lowers SETTINGS_MAX_CONCURRENT_STREAMS to 0 while three
// requests wait (RFC 9113 section 6.5.2: 0 is not special): the client opens
// no stream while the limit is 0 and keeps the requests queued on the one
// connection, neither failing them nor dialing another. Once the server
// raises the limit to 1 they all complete in turn.
@(test)
client_waits_at_an_http2_concurrency_limit_of_zero :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	us_runtime(&r)
	listener, port := loopback_listener()
	peer := H2C_Script{listener = listener, mode = .Limit_One, change_to = 0, raise_to = 1, raise_after = 5}
	peer.worker = thread.create_and_start_with_poly_data(&peer, h2c_script_serve)
	configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = port}, protocols = {.HTTP2}, max_connections = 4}}
	jobs: [4]UC_Job
	for &j, i in jobs {
		j = {client = 0, method = .GET, path = "/zero", timeout = 10 * time.Second, after = 1 if i > 0 else 0}
	}
	run := UC_Runner {
		port      = port,
		configs   = configs[:],
		jobs      = jobs[:],
		cleartext = true,
	}
	uc_run(t, &run, &r)
	for &j, i in jobs {
		testing.expectf(t, j.error == nil && j.status == 200, "request %d: %v %d (%v)", i, j.error, j.status, j.failure)
	}
	uc_free(&run)
	end_runtime(t, &r)
	thread.join(peer.worker)
	thread.destroy(peer.worker)
	// The peer accepts one connection: a second dial would wait here.
	assert(net.set_blocking(listener, false) == .None)
	extra, _, accepted := e2e_accept_tcp(listener)
	if accepted == nil {
		net.close(extra)
	}
	testing.expectf(t, accepted != nil, "the client dialed a second connection")
	net.close(listener)
	testing.expect(t, peer.raised, "the server raised its limit")
	testing.expect_value(t, peer.zero_requests, 0)
	testing.expect_value(t, peer.requests, 4)
	testing.expect_value(t, peer.max_open, 1)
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
		testing.expectf(t, j.error != nil, "request %d failed with its dial: %v", i, j.error)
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
// .Invalid_Config, and client_exchange_failure is the TLS failure.
@(test)
client_untrusted_certificate_keeps_the_tls_cause :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		uc_site_stop(t, site)
		return
	}
	// Roots of another CA than the one behind the site's certificate.
	other := new(async.Cert_Pool, runtime.heap_allocator())
	defer free(other, runtime.heap_allocator())
	if added, roots_error := async.cert_pool_parse(other, ROOT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer async.cert_pool_destroy(other)
	port := site.app.port
	dial := uc_dial(port, other)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.HTTP2}},
		{dial = dial, protocols = {.HTTP3}, h3_pool = &site.pool},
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
		testing.expectf(t, async.is_network_error(j.error), "%v: %v", protocols, j.error)
		testing.expectf(t, uc_tls_cause(j.failure), "%v: client_exchange_failure: %v", protocols, j.failure)
	}
	uc_free(&run)
	uc_site_stop(t, site)
}

// client_deadline_fires_while_the_server_stalls_the_head's deadline. Its
// connections are warm before it begins, so it has only the request's write
// to cover, not a dial and a handshake, and it is past what a loaded host
// stalls a task for: under 8 parallel copies beside the e2e suite the HTTP/3
// handshake alone took more than the half of 600 ms the attempt had, and the
// request never reached the wire. UC_STALL_LIMIT, the bound on when a failure
// came, is a hang guard. The site's HTTP/2 server waits UC_STALL_LIMIT for a
// head: its default response_timeout (5 s) would otherwise reset the stream
// at or before the client's deadline.
UC_STALL_DEADLINE :: 10 * time.Second when .Address in ODIN_SANITIZER_FLAGS else 5 * time.Second
UC_STALL_LIMIT :: 60 * time.Second

// The server stalls the response head (/hold): the exchange's deadline fires
// on each protocol and the exchange fails with .Timeout, the same kind in the
// Error and in client_exchange_failure (docs/errors.md row 15). Each client's
// connection is opened by a /hello first. client_exchange_sent says nothing
// was on the wire right after the begin, and that the request was on the
// wire (and no response) while the head was awaited and at the failure: a
// failed request that reached the server is not safely sent again.
@(test)
client_deadline_fires_while_the_server_stalls_the_head :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	#assert(UC_STALL_DEADLINE < UC_STALL_LIMIT)
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}, http2 = {response_timeout = UC_STALL_LIMIT}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.HTTP2}},
		{dial = dial, protocols = {.HTTP3}, h3_pool = &site.pool},
	}
	expected := [?]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/hello"},
		{client = 1, method = .GET, path = "/hello"},
		{client = 2, method = .GET, path = "/hello"},
		{client = 0, method = .GET, path = "/hold", timeout = UC_STALL_DEADLINE, after = 1},
		{client = 1, method = .GET, path = "/hold", timeout = UC_STALL_DEADLINE, after = 2},
		{client = 2, method = .GET, path = "/hold", timeout = UC_STALL_DEADLINE, after = 3},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	for &j in jobs[:3] {
		testing.expectf(t, j.error == nil && j.status == 200, "%v: the warm-up answered: %v %d", expected[j.client], j.error, j.status)
	}
	for &j in jobs[3:] {
		want := expected[j.client]
		took := time.tick_diff(j.began, j.ended)
		testing.expectf(t, j.error == .Deadline_Exceeded, "%v: %v", want, j.error)
		testing.expectf(t, j.failure == .Deadline_Exceeded, "%v: client_exchange_failure(...): %v", want, j.failure)
		testing.expectf(t, j.bound && j.protocol == want, "%v: ran on %v", want, j.protocol)
		testing.expectf(t, took >= 250 * time.Millisecond && took < UC_STALL_LIMIT, "%v: failed after %v", want, took)
		testing.expectf(t, j.sent_begin == {false, false}, "%v: sent right after the begin: %v", want, j.sent_begin)
		testing.expectf(t, j.saw_wire, "%v: the request was seen on the wire while the head was awaited", want)
		testing.expectf(t, !j.saw_started, "%v: no response started", want)
		testing.expectf(t, j.sent_end == {true, false}, "%v: sent at the failure: %v", want, j.sent_end)
	}
	uc_free(&run)
	uc_site_stop(t, site)
}

// Nothing listens at the port: the exchange fails before any byte, so
// client_exchange_sent stays (false, false) and the request may be sent again.
// The dial's failure is a .Network_Error with its cause (docs/errors.md row 20).
@(test)
client_sent_stays_false_when_the_dial_fails :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	us_runtime(&r)
	listener, port := loopback_listener()
	net.close(listener)
	configs := [?]async.Client_Config {
		{dial = {host = "127.0.0.1", port = port}, protocols = {.HTTP1}},
		{dial = {host = "127.0.0.1", port = port}, protocols = {.HTTP2}},
	}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/hello", timeout = 5 * time.Second},
		{client = 1, method = .GET, path = "/hello", timeout = 5 * time.Second},
	}
	run := UC_Runner {
		port      = port,
		configs   = configs[:],
		jobs      = jobs[:],
		cleartext = true,
	}
	uc_run(t, &run, &r)
	for &j in jobs {
		protocols := configs[j.client].protocols
		testing.expectf(t, async.is_network_error(j.error), "%v: %v", protocols, j.error)
		testing.expectf(t, j.sent_end == {false, false}, "%v: sent after a failure before any byte: %v", protocols, j.sent_end)
		testing.expect(t, !j.saw_wire && !j.saw_started, "never on the wire")
	}
	uc_free(&run)
	end_runtime(t, &r)
}

// A response with trailers: HTTP/2 delivers them after the body (the server
// facade can send them over HTTP/2 only), HTTP/1.1 and HTTP/3 return none, and
// the server says .Unsupported_Operation for those two (docs/errors.md row 18).
@(test)
client_trailers_follow_the_response_over_http2 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.HTTP2}},
		{dial = dial, protocols = {.HTTP3}, h3_pool = &site.pool},
	}
	expected := [?]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/trailers"},
		{client = 1, method = .GET, path = "/trailers"},
		{client = 2, method = .GET, path = "/trailers"},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	for &j in jobs {
		want := expected[j.client]
		testing.expectf(t, j.error == nil && j.status == 200, "%v: %v %d", want, j.error, j.status)
		testing.expectf(t, j.protocol == want, "%v: ran on %v", want, j.protocol)
		testing.expectf(t, string(j.received[:]) == "trailed", "%v: body %q", want, string(j.received[:]))
		if want == .HTTP2 {
			testing.expect_value(t, j.trailer_count, 1)
			testing.expectf(t, string(j.trailer_text[:j.trailer_len]) == "x-checksum: abc", "%v: trailer %q", want, string(j.trailer_text[:j.trailer_len]))
		} else {
			testing.expectf(t, j.trailer_count == 0, "%v: %d trailers", want, j.trailer_count)
		}
	}
	uc_free(&run)
	uc_site_stop(t, site)
	testing.expect_value(t, site.app.trailer_error[.HTTP2], nil)
	testing.expect_value(t, site.app.trailer_error[.HTTP1], .Unsupported_Operation)
	testing.expect_value(t, site.app.trailer_error[.HTTP3], .Unsupported_Operation)
}

// An HTTP/3 server that is not the facade: the capsule's listener on a worker
// thread, which can answer with trailers (the facade cannot).
UC_H3_Peer :: struct {
	listener: http3.Server,
	worker:   ^thread.Thread,
	stop:     bool,
	store:    ^async.Certificate,
	port:     int,
}

uc_h3_trailers := [1]http3.Field{{"x-checksum", "abc", false}}

uc_h3_handler :: proc(user: rawptr, request: ^http3.Server_Request, response: ^http3.Server_Response) -> http3.Response_Status {
	response.status = 200
	response.body = transmute([]u8)string("trailed")
	response.trailers = uc_h3_trailers[:]

	return .Ready
}

uc_h3_start :: proc(t: ^testing.T, p: ^UC_H3_Peer) -> bool {
	store, error := async.certificate_from_pem(H3E_CERT, H3E_KEY, runtime.heap_allocator())
	assert(error == nil)
	p.store = store
	p.listener.config = http3.listener_config_default()
	p.listener.config.endpoint = {net.IP4_Loopback, 0}
	p.listener.config.get_certificate = e2e_certificate
	p.listener.config.get_certificate_user = store
	p.listener.config.on_request = uc_h3_handler
	port, listening := http3.listener_listen(&p.listener)
	if !testing.expect(t, listening, "the capsule listener listens") {
		return false
	}
	p.port = port
	p.worker = thread.create_and_start_with_poly_data(p, proc(p: ^UC_H3_Peer) {
		for !sync.atomic_load(&p.stop) {
			http3.listener_step(&p.listener)
			thread.yield()
		}
	})

	return true
}

uc_h3_stop :: proc(p: ^UC_H3_Peer) {
	if p.worker != nil {
		sync.atomic_store(&p.stop, true)
		thread.join(p.worker)
		thread.destroy(p.worker)
	}
	http3.listener_close(&p.listener)
	_ = async.certificate_destroy(p.store)
}

// The same over HTTP/3, against a server that sends response trailers:
// client_exchange_trailers returns them after the body, as it does over HTTP/2.
@(test)
client_trailers_follow_the_response_over_http3 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	us_runtime(&r)
	peer := new(UC_H3_Peer, runtime.heap_allocator())
	defer free(peer, runtime.heap_allocator())
	if !uc_h3_start(t, peer) {
		uc_h3_stop(peer)
		end_runtime(t, &r)
		return
	}
	roots := new(async.Cert_Pool, runtime.heap_allocator())
	defer free(roots, runtime.heap_allocator())
	if added, roots_error := async.cert_pool_parse(roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool, runtime.heap_allocator())
	defer free(pool, runtime.heap_allocator())
	assert(async.h3_pool_init(pool, {}) == nil)
	configs := [?]async.Client_Config{{dial = uc_dial(peer.port, roots), protocols = {.HTTP3}, h3_pool = pool}}
	jobs := [?]UC_Job{{client = 0, method = .GET, path = "/trailers", timeout = 10 * time.Second}}
	run := UC_Runner {
		port    = peer.port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	j := &jobs[0]
	testing.expectf(t, j.error == nil && j.status == 200, "%v %d (%v)", j.error, j.status, j.failure)
	testing.expectf(t, j.bound && j.protocol == .HTTP3, "ran on %v", j.protocol)
	testing.expectf(t, string(j.received[:]) == "trailed", "body %q", string(j.received[:]))
	testing.expect_value(t, j.trailer_count, 1)
	testing.expectf(t, string(j.trailer_text[:j.trailer_len]) == "x-checksum: abc", "trailer %q", string(j.trailer_text[:j.trailer_len]))
	uc_free(&run)
	testing.expect_value(t, async.h3_pool_destroy(pool), nil)
	async.cert_pool_destroy(roots)
	uc_h3_stop(peer)
	end_runtime(t, &r)
}

// The factor client_default_deadline_ends_at_the_head scales its times by.
// Under the address sanitizer on CI the TLS connects alone took more than a
// second, so the head bound fired before any head could come; the times are
// scaled there, not the assertions.
UC_HEAD_SCALE :: 4 when .Address in ODIN_SANITIZER_FLAGS else 1

// The head bound of client_test's default-deadline test: Client_Config's
// head_timeout, which stands in for CLIENT_DEFAULT_TIMEOUT there so the test
// takes seconds instead of the default's 30. It covers the dial, the TLS
// handshake and the server's head: at 1 s a loaded host (12 copies beside
// the e2e suite and CPU hogs) missed it in 5 of 96 runs, some still dialing,
// so it is UC_HEAD_SCALE * 5 s, a bound only a stalled exchange meets.
UC_HEAD_TIMEOUT :: UC_HEAD_SCALE * 5 * time.Second
// How long the paced downloads take at least: past UC_HEAD_TIMEOUT.
UC_PACED_DOWNLOAD :: UC_HEAD_TIMEOUT + UC_HEAD_SCALE * 2 * time.Second

// The client's default deadline (plan 082 review, F6): head_timeout
// (CLIENT_DEFAULT_TIMEOUT, 30 s, when zero) bounds an exchange begun without
// a deadline only until its head. With head_timeout at UC_HEAD_TIMEOUT, a 4 MiB
// download read over UC_PACED_DOWNLOAD completes over HTTP/1.1 and HTTP/2 (whose stream window
// is held to 256 KiB, so the stream stays open past the bound instead of
// arriving whole into the client's buffers); a server that sends no head
// fails at the bound; and CLIENT_NO_DEADLINE waits for a head that comes
// past it (US_LATE_HEAD): after the other exchanges ended, so only that
// head's arrival wakes the client's task. Under the address sanitizer every
// one of these times is UC_HEAD_SCALE times as long.
@(test)
client_default_deadline_ends_at_the_head :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, UC_HEAD_SCALE * 120 * time.Second)
	defer free_all(context.temp_allocator)
	testing.expect_value(t, async.CLIENT_DEFAULT_TIMEOUT, 30 * time.Second)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	// The server caps each accepted socket's send buffer, so a reader at this
	// pace wakes inside the default write stall. The window stays wider: the
	// paced download shares the runtime with the other exchanges.
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2}, {write_timeout = 30 * time.Second}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	dial := uc_dial(port, &site.roots)
	narrow := async.H2_CLIENT_DEFAULT_LIMITS
	narrow.stream_receive_window_bytes = 65536
	narrow.stream_receive_window_max_bytes = 262144
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}, head_timeout = UC_HEAD_TIMEOUT},
		{dial = dial, protocols = {.HTTP2}, http2 = {limits = narrow}, head_timeout = UC_HEAD_TIMEOUT},
		{dial = dial, protocols = {.HTTP1}, head_timeout = UC_HEAD_TIMEOUT},
		{dial = dial, protocols = {.HTTP1}, head_timeout = UC_HEAD_TIMEOUT},
	}
	// UC_PACED_DOWNLOAD at least for H1R_STREAM_BYTES.
	pace := int(i64(H1R_STREAM_BYTES) * i64(time.Second) / i64(UC_PACED_DOWNLOAD))
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/stream", timeout = -1, pace = pace},
		{client = 1, method = .GET, path = "/stream", timeout = -1, pace = pace},
		{client = 2, method = .GET, path = "/hold", timeout = -1},
		{client = 3, method = .GET, path = "/late-head", unbounded = true},
	}
	run := UC_Runner{port = port, configs = configs[:], jobs = jobs[:], limit = UC_HEAD_SCALE * 60 * time.Second}
	uc_run(t, &run, &r)
	for &j, i in jobs {
		log.infof("job %d (%s, client %d): %v, status %d, %d octets, after %v", i, j.path, j.client, j.error, j.status, len(j.received), time.tick_diff(j.began, j.ended))
	}
	for i in 0 ..< 2 {
		j := &jobs[i]
		testing.expectf(t, j.error == nil && len(j.received) == H1R_STREAM_BYTES, "the paced download %d completed: %v, %d octets", i, j.error, len(j.received))
		testing.expectf(t, time.tick_diff(j.began, j.ended) > UC_HEAD_TIMEOUT + UC_HEAD_SCALE * 500 * time.Millisecond, "download %d outlasted the head bound (%v)", i, time.tick_diff(j.began, j.ended))
	}
	hold := &jobs[2]
	waited := time.tick_diff(hold.began, hold.ended)
	// Not before the bound; the upper end is a hang guard only.
	testing.expectf(t, hold.error == .Deadline_Exceeded && waited >= UC_HEAD_TIMEOUT - 100 * time.Millisecond && waited < UC_HEAD_TIMEOUT + UC_HEAD_SCALE * 30 * time.Second, "a missing head failed at the bound: %v after %v", hold.error, waited)
	late := &jobs[3]
	testing.expectf(t, late.error == nil && late.status == 200 && string(late.received[:]) == "late", "CLIENT_NO_DEADLINE waited for the late head: %v %d %q", late.error, late.status, string(late.received[:]))
	testing.expectf(t, time.tick_diff(late.began, late.ended) >= US_LATE_HEAD, "the late head came past the bound (%v)", time.tick_diff(late.began, late.ended))
	uc_free(&run)
	uc_site_stop(t, site)
}

// True for a cause of the TLS engine: its area enums and alerts.
uc_tls_cause :: proc(e: async.Error) -> bool {
	#partial switch _ in e {
	case async.TLS_General_Error,
	     async.TLS_Protocol_Error,
	     async.TLS_Client_Error,
	     async.TLS_Hello_Error,
	     async.TLS_Record_Error,
	     async.TLS_Handshake_Error,
	     async.TLS_Authentication_Error,
	     async.TLS_Cert_Pool_Error,
	     async.TLS_Server_Handshake_Error,
	     async.TLS_IO_Error,
	     async.Certificate_Error:
		return true
	}

	return false
}

// An idle pooled HTTP/1.1 connection over TLS that the server closed (its
// idle_timeout sends close_notify and closes) is not reused: the next
// request, a POST the client never retries, goes out on a new connection and
// succeeds (RFC 9112 section 9.3.1). The TCP case is pinned in-package. The
// idle timeout also bounds the wait for the first request, so it is a hang
// guard on that: with 100 ms a loaded host held the client past it, and the
// server closed the new connection before the GET arrived.
@(test)
client_drops_an_idle_tls_connection_the_server_closed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1}, http1 = {idle_timeout = 2 * time.Second}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	configs := [?]async.Client_Config{{dial = uc_dial(port, &site.roots), protocols = {.HTTP1}}}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/hello"},
		{client = 0, method = .POST, path = "/echo", body = transmute([]u8)string("posted"), after = 1},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
		gap     = 4 * time.Second,
	}
	uc_run(t, &run, &r)
	for &j in jobs {
		testing.expectf(t, j.error == nil && j.status == 200, "%s: %v %d (%v)", j.path, j.error, j.status, j.failure)
	}
	testing.expect_value(t, string(jobs[1].received[:]), "posted")
	testing.expect_value(t, us_count(&site.app.requests, .HTTP1), 2)
	uc_free(&run)
	uc_site_stop(t, site)
}

// Eight requests begun at once to a new origin over TLS: the Client dials
// one connection, learns h2 by ALPN, and multiplexes all eight on it (RFC
// 9113 section 9.1: one HTTP/2 connection per origin), never a second dial
// while the first one's protocol is unknown.
@(test)
client_shares_one_http2_connection_among_its_first_requests :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(H3E_CERT, H3E_KEY, allocator)
	assert(store_error == nil)
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	alpn := []string{async.ALPN_H2}
	tls := async.Accept_TLS_Config {
		certificates = {store},
		next_protos  = alpn,
	}
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	app.tls = &tls
	h2e_app_start(&app, &r, {})
	configs := [?]async.Client_Config{{dial = uc_dial(app.port, &roots)}}
	jobs: [8]UC_Job
	for &j in jobs {
		j = {client = 0, method = .GET, path = "/hello", timeout = 10 * time.Second}
	}
	run := UC_Runner {
		port    = app.port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	for &j, i in jobs {
		testing.expectf(t, j.error == nil && j.status == 200, "request %d: %v %d (%v)", i, j.error, j.status, j.failure)
		testing.expectf(t, j.bound && j.protocol == .HTTP2, "request %d ran on %v", i, j.protocol)
	}
	uc_free(&run)
	sync.lock(&app.mu)
	conns := app.conn_count
	sync.unlock(&app.mu)
	testing.expect_value(t, conns, 1)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	async.cert_pool_destroy(&roots)
	testing.expect(t, async.certificate_destroy(store) == nil, "store destroyed")
}

// Several set-cookie fields stay apart over each protocol (RFC 9110 section
// 5.3: set-cookie cannot be combined into one line; RFC 9113 section 8.2.3
// joins only cookie): the client's head lists a=1 and b=2 as two fields, in
// order, whatever carried them.
@(test)
client_keeps_set_cookie_fields_apart_on_each_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		uc_site_stop(t, site)
		return
	}
	dial := uc_dial(site.app.port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.HTTP2}},
		{dial = dial, protocols = {.HTTP3}, h3_pool = &site.pool},
	}
	expected := [?]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
	jobs: [len(configs)]UC_Job
	for i in 0 ..< len(configs) {
		jobs[i] = {client = i, method = .GET, path = "/set-cookies"}
	}
	run := UC_Runner {
		port    = site.app.port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	for &j in jobs {
		want := expected[j.client]
		testing.expectf(t, j.error == nil && j.status == 200, "%v: %v %v %d", want, j.error, j.failure, j.status)
		testing.expectf(t, j.bound && j.protocol == want, "ran on %v (want %v)", j.protocol, want)
		testing.expectf(t, j.set_cookie_count == 2, "%v: %d set-cookie fields", want, j.set_cookie_count)
		testing.expectf(
			t,
			string(j.set_cookies[0][:j.set_cookie_lens[0]]) == "a=1" && string(j.set_cookies[1][:j.set_cookie_lens[1]]) == "b=2",
			"%v: %q, %q",
			want,
			string(j.set_cookies[0][:j.set_cookie_lens[0]]),
			string(j.set_cookies[1][:j.set_cookie_lens[1]]),
		)
	}
	uc_free(&run)
	uc_site_stop(t, site)
}

// Two requests waiting on one dial, the first cancelled (and destroyed)
// before the dial completed.
UC_Queued :: struct {
	r:          ^async.Runtime,
	task:       async.Task,
	client:     async.Client,
	port:       int,
	first:      async.Client_Exchange,
	second:     async.Client_Exchange,
	requests:   [2]async.HTTP_Request,
	begun:      bool,
	second_up:  bool,
	status:     int,
	body:       [dynamic]u8,
	error:      async.Error,
	ended:      bool,
	shut:       bool,
	done:       sync.Sema,
}

uc_queued_resume :: proc(data: rawptr) -> async.Resume_Result {
	q := cast(^UC_Queued)data
	if !q.begun {
		q.begun = true
		config := async.Client_Config {
			dial      = {host = "127.0.0.1", port = q.port},
			protocols = {.HTTP2},
		}
		if q.error = async.client_begin(&q.client, &q.task, config); q.error != nil {
			return .Done
		}
		deadline := async.deadline_after(q.r, 10 * time.Second)
		if q.error = async.client_exchange_begin(&q.client, &q.first, &q.requests[0], -1, {deadline = deadline}); q.error != nil {
			q.ended = true
		}
		if q.error == nil {
			q.error = async.client_exchange_begin(&q.client, &q.second, &q.requests[1], -1, {deadline = deadline})
			q.second_up = q.error == nil
			q.ended = !q.second_up
		}
		// The dial has not completed: the first one is given up while it
		// waits for it.
		async.client_exchange_cancel(&q.first)
		async.client_exchange_destroy(&q.first)
	}
	for !q.ended {
		if q.status == 0 {
			head, error := async.client_exchange_head(&q.second)
			if error == .Pending {
				return async.client_resume(&q.client)
			}
			if error != nil {
				q.error, q.ended = error, true
				break
			}
			q.status = head.status
		}
		buffer: [256]u8
		n, error := async.client_exchange_read(&q.second, buffer[:])
		if n > 0 {
			append(&q.body, ..buffer[:n])
			continue
		}
		if error == .Pending {
			return async.client_resume(&q.client)
		}
		if error != .EOF {
			q.error = error
		}
		q.ended = true
	}
	if !q.shut {
		q.shut = true
		if q.second_up {
			async.client_exchange_destroy(&q.second)
		}
		_ = async.client_shutdown(&q.client, async.deadline_after(q.r, time.Second))
	}
	return async.client_resume(&q.client)
}

// Cancelling the first of two requests that wait on one dial does not abort
// the dial: the second still gets the connection, and only one is made.
@(test)
client_cancelling_the_first_queued_request_keeps_the_dial :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	q := new(UC_Queued, runtime.heap_allocator())
	q.r, q.port = &r, app.port
	q.body = make([dynamic]u8, runtime.heap_allocator())
	url := fmt.tprintf("http://127.0.0.1:%d/hello", app.port)
	q.requests = {{method = .GET, url = url}, {method = .GET, url = url}}
	q.task = {
		data = q,
		resume = uc_queued_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.client_cancel(&(cast(^UC_Queued)data).client)
		},
		on_done = proc(data: rawptr) {
			q := cast(^UC_Queued)data
			async.client_destroy(&q.client)
			sync.post(&q.done)
		},
	}
	assert(async.spawn(&r, &q.task) == nil)
	if !sync.sema_wait_with_timeout(&q.done, 20 * time.Second) {
		testing.expect(t, false, "the client retired in time")
		async.cancel(&r, &q.task)
		sync.wait(&q.done)
	}
	testing.expectf(t, q.error == nil && q.status == 200, "the second request: %v %d", q.error, q.status)
	testing.expect_value(t, string(q.body[:]), "hello\n")
	sync.lock(&app.mu)
	conns := app.conn_count
	sync.unlock(&app.mu)
	testing.expect_value(t, conns, 1)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	delete(q.body)
	free(q, runtime.heap_allocator())
}

// The waiting requests of one client, for client_queue_refuses_past_max_queued.
UQ_Probe :: struct {
	task:     async.Task,
	client:   async.Client,
	config:   async.Client_Config,
	url:      string,
	requests: [3]async.HTTP_Request,
	xs:       [3]async.Client_Exchange,
	begin:    async.Error,
	errors:   [3]async.Error,
	done:     sync.Sema,
}

// With max_queued 2, a client whose first connection is still being dialed
// queues two requests and refuses the third at once with .Capacity (Envoy's
// pending-request overflow), instead of growing its queue without bound.
@(test)
client_queue_refuses_past_max_queued :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	defer free_all(context.temp_allocator)
	// The server accepts nothing: the dial stays in its handshake.
	listener, listen_error := e2e_listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	defer net.close(listener)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	assert(endpoint_error == .None)

	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 4}) == nil)
	p := new(UQ_Probe)
	defer free(p)
	p.config = {
		dial       = {host = "127.0.0.1", port = endpoint.port},
		protocols  = {.HTTP1},
		max_queued = 2,
	}
	p.url = fmt.tprintf("http://127.0.0.1:%d/", endpoint.port)
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> async.Resume_Result {
			p := cast(^UQ_Probe)data
			p.begin = async.client_begin(&p.client, &p.task, p.config)
			if p.begin == nil {
				for &x, i in p.xs {
					p.requests[i] = {
						method = .GET,
						url    = p.url,
					}
					p.errors[i] = async.client_exchange_begin(&p.client, &x, &p.requests[i])
				}
				for &x in p.xs {
					async.client_exchange_destroy(&x)
				}
			}
			sync.post(&p.done)
			return .Done
		},
		on_done = proc(data: rawptr) {
			p := cast(^UQ_Probe)data
			if p.begin == nil {
				async.client_destroy(&p.client)
			}
		},
	}
	assert(async.register(&r, &p.task) == nil)
	assert(async.wake(&r, &p.task))
	assert(async.start(&r) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 10 * time.Second))
	assert(async.wait_idle(&r) == nil)
	testing.expect_value(t, p.begin, nil)
	testing.expect_value(t, p.errors[0], nil)
	testing.expect_value(t, p.errors[1], nil)
	testing.expect_value(t, p.errors[2], async.Error(.Capacity))
	testing.expect_value(t, async.destroy(&r), nil)
	testing.expect_value(t, async.CLIENT_DEFAULT_MAX_QUEUED, 1024)
}

// The requests of one HTTP/3 client, for
// client_h3_refuses_a_request_when_every_lane_is_held.
UQ_H3_Probe :: struct {
	task:     async.Task,
	client:   async.Client,
	config:   async.Client_Config,
	url:      string,
	requests: [2]async.HTTP_Request,
	xs:       [2]async.Client_Exchange,
	begin:    async.Error,
	errors:   [2]async.Error,
	failure:  async.Error,
	started:  bool,
	held:     bool,
	done:     sync.Sema,
}

// An HTTP/3 pool of one lane, held by a request whose server never answers
// (its handshake waits): a second request is refused at once from
// client_exchange_begin with .Capacity, as a full TCP queue refuses one
// (client_queue_refuses_past_max_queued), instead of beginning and failing
// later from a resume.
@(test)
client_h3_refuses_a_request_when_every_lane_is_held :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	defer free_all(context.temp_allocator)
	// A UDP socket that reads nothing: the lane's handshake never ends.
	silent, bound := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(bound == nil)
	defer net.close(silent)
	endpoint, endpoint_error := net.bound_endpoint(silent)
	assert(endpoint_error == .None)
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer async.cert_pool_destroy(&roots)
	pool := new(async.H3_Pool)
	defer free(pool)
	assert(async.h3_pool_init(pool, {max_lanes = 1, allocator = runtime.heap_allocator()}) == nil)
	defer async.h3_pool_destroy(pool)

	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 4}) == nil)
	p := new(UQ_H3_Probe)
	defer free(p)
	p.config = {
		dial      = uc_dial(endpoint.port, &roots),
		protocols = {.HTTP3},
		h3_pool   = pool,
	}
	p.url = fmt.tprintf("https://127.0.0.1:%d/", endpoint.port)
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> async.Resume_Result {
			p := cast(^UQ_H3_Probe)data
			if !p.started {
				p.started = true
				p.begin = async.client_begin(&p.client, &p.task, p.config)
				if p.begin != nil {
					sync.post(&p.done)
					return .Done
				}
				p.requests[0] = {method = .GET, url = p.url}
				p.errors[0] = async.client_exchange_begin(&p.client, &p.xs[0], &p.requests[0])
			}
			step := async.client_resume(&p.client)
			if p.errors[0] == nil && !p.xs[0]._h3._begun && step != .Done {
				// The first request's name is still resolving.
				return step
			}
			p.held = p.xs[0]._h3._begun
			p.requests[1] = {method = .POST, url = p.url}
			p.errors[1] = async.client_exchange_begin(&p.client, &p.xs[1], &p.requests[1], 0)
			p.failure = async.client_exchange_failure(&p.xs[1])
			for &x in p.xs {
				async.client_exchange_destroy(&x)
			}
			sync.post(&p.done)
			return .Done
		},
		// A TLS client's task must say how it is cancelled.
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			p := cast(^UQ_H3_Probe)data
			if p.begin == nil && p.started {
				return async.client_cancel(&p.client)
			}
			return .Done
		},
		on_done = proc(data: rawptr) {
			p := cast(^UQ_H3_Probe)data
			if p.begin == nil {
				async.client_destroy(&p.client)
			}
		},
	}
	assert(async.register(&r, &p.task) == nil)
	assert(async.wake(&r, &p.task))
	assert(async.start(&r) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 20 * time.Second))
	assert(async.wait_idle(&r) == nil)
	testing.expect_value(t, p.begin, nil)
	testing.expect_value(t, p.errors[0], nil)
	testing.expect(t, p.held, "the first request did not hold the lane")
	testing.expect_value(t, p.errors[1], async.Error(.Capacity))
	testing.expect_value(t, p.failure, async.Error(.Capacity))
	testing.expect_value(t, async.destroy(&r), nil)
}
