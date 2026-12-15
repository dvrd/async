package async_e2e

// The HTTP/3 listener facade (src/http3.odin) over loopback UDP: curl with
// --http3-only as a client (a GET, a POST body echoed back, a response larger
// than the exchange's retained window, an answer after deferred work), the
// http/v3 capsule's client opening RFC 9220 tunnels echoed by the handler and
// by an attached step, and an idle listener that must not cost resumes.

import "base:intrinsics"
import "base:runtime"
import "core:fmt"
import "core:log"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"
import http "shared:async/http"
import http3 "shared:async/http/v3"
import owned "shared:async/owned"

H3E_CERT :: #load("../../testdata/credentials/rsa2048-valid.pem")
H3E_KEY :: #load("../../testdata/credentials/rsa2048.pem")
H3E_BIG :: 200000
H3E_UPLOAD :: 20000
H3E_CHUNK :: 16384

H3E_Route :: enum {
	Unknown,
	// An extended CONNECT for a protocol the handler does not support: it
	// records the :protocol it saw and answers 501.
	Udp,
	Hello,
	Echo,
	Big,
	Defer,
	Direct,
	Step,
	Gzip,
	Slow,
	Timer,
	Bulk,
	// A tunnel that resets its stream with H3E_RESET_CODE after it read a byte.
	Reset,
	// A response that cancels its exchange after five of its hundred bytes:
	// the listener resets the request's stream.
	Abort,
	// A response of H3E_BIG bytes that stops after its first chunk and waits
	// for the client to give it up: the request is still open when it does.
	Stall,
	// A gzip response head and no body: the head reaches the client while the
	// response is still open.
	Gzip_Stall,
}

// H3_REQUEST_INCOMPLETE: not the capsule's default H3_REQUEST_CANCELLED, so a
// peer_code that carries it came from the peer.
H3E_RESET_CODE :: 0x10d

H3E_Tunnel_Seen :: struct {
	calls:          int,
	readable_first: int,
	writable_first: int,
	off_task:       int,
	echoed:         int,
	finished:       bool,
}

H3E_App :: struct {
	r:           ^async.Runtime,
	task:        async.Task,
	listener:    async.H3_Server,
	config:      async.H3_Server_Config,
	store:       ^async.Certificate,
	begun:       bool,
	begin_error: async.Error,
	port:        int,
	stats:       async.H3_Server_Stats,
	stop:        bool,
	resumes:     int,
	// The stops h3_server_cancel answered .Waiting.
	cancel_waits: int,
	// Whether every other listener of the port had ended when
	// h3_server_cancel answered .Done.
	others_ended: bool,
	ready:       sync.Sema,
	done:        sync.Sema,
	// What the handlers saw, read once the listener retired.
	requests:    int,
	closed:      int,
	resets:      int,
	scheme:      [16]u8,
	scheme_len:  int,
	deferred:    int,
	off_task:    int,
	direct:      H3E_Tunnel_Seen,
	step:        H3E_Tunnel_Seen,
	// The /gzip route: whether the request offered gzip.
	offered:     bool,
	// The /timer tunnel (h3_tunnel_wake_at): ticks when each deadline was
	// set and when the step ran past it; steps in all.
	timer_set:   time.Tick,
	timer_fired: time.Tick,
	past_set:    time.Tick,
	past_fired:  time.Tick,
	timer_steps: int,
	// The /slow route: h3_server_open_requests and whether the request
	// carried the listener's allocator; how long it waits, zero 600 ms.
	open_seen:   int,
	allocator:   bool,
	slow_pause:  time.Duration,
	// The /bulk tunnel: bytes echoed, and whether it finished.
	bulk_echoed:   int,
	bulk_finished: bool,
	// The peer's port of each of the first requests: a new QUIC connection
	// from the pool comes from a new UDP socket.
	peer_ports:    [8]int,
	// /udp: the request's :protocol and method as the handler saw them, and
	// whether its 501 went to h3_respond.
	udp_protocol:   [32]u8,
	udp_protocol_n: int,
	udp_method:     [16]u8,
	udp_method_n:   int,
	udp_answered:   bool,
}

// One request's handler state, in request.user.
H3E_Req :: struct {
	app:       ^H3E_App,
	route:     H3E_Route,
	x:         async.Exchange_Body,
	responded: bool,
	body:      [dynamic]u8,
	produced:  int,
	tunnel:    async.H3_Server_Tunnel,
	accepted:  bool,
	finished:  bool,
	deferring: bool,
	worked:    bool,
	out:       [128]u8,
	out_at:    int,
	out_len:   int,
	// /bulk: the bytes read and not yet echoed.
	bulk:      [4096]u8,
	bulk_at:   int,
	bulk_len:  int,
}

h3e_route :: proc(path: string) -> H3E_Route {
	switch path {
	case "/hello":
		return .Hello
	case "/echo":
		return .Echo
	case "/big":
		return .Big
	case "/defer":
		return .Defer
	case "/udp":
		return .Udp
	case "/direct":
		return .Direct
	case "/step", "/local":
		return .Step
	case "/reset":
		return .Reset
	case "/gzip", "/gzip-empty", "/gzip-partial", "/gzip-two", "/br-wide":
		return .Gzip
	case "/slow":
		return .Slow
	case "/timer":
		return .Timer
	case "/bulk":
		return .Bulk
	case "/abort":
		return .Abort
	case "/stall":
		return .Stall
	case "/gzip-stall":
		return .Gzip_Stall
	}

	return .Unknown
}

h3e_byte :: proc(i: int) -> u8 {
	return u8('A' + i % 26)
}

// Starts a runtime and the listener task; returns once the listener is bound.
h3e_start :: proc(t: ^testing.T, app: ^H3E_App, r: ^async.Runtime, config: async.H3_Server_Config) -> bool {
	assert(async.init(r, {workers = 2, task_capacity = 8, io_capacity = 8}) == nil)
	assert(async.start(r) == nil)
	store, store_error := async.certificate_from_pem(H3E_CERT, H3E_KEY, runtime.heap_allocator())
	assert(store_error == nil)
	app.r = r
	app.store = store
	app.config = config
	app.config.endpoint = {net.IP4_Loopback, 0}
	app.config.get_certificate = e2e_certificate
	app.config.get_certificate_user = store
	app.direct = {readable_first = -1, writable_first = -1}
	app.step = {readable_first = -1, writable_first = -1}
	app.task = {
		data    = app,
		resume  = h3e_resume,
		on_done = h3e_done,
	}
	assert(async.register(r, &app.task) == nil)
	assert(async.wake(r, &app.task))
	if !testing.expect(t, sync.sema_wait_with_timeout(&app.ready, 5 * time.Second), "the listener began") {
		return false
	}

	return testing.expectf(t, app.begin_error == nil && app.port > 0, "h3_server_begin: %v port %d", app.begin_error, app.port)
}

h3e_resume :: proc(data: rawptr) -> async.Resume_Result {
	app := cast(^H3E_App)data
	intrinsics.atomic_add(&app.resumes, 1)
	if !app.begun {
		app.begun = true
		app.begin_error = async.h3_server_begin(&app.listener, &app.task, app.config, h3e_handler, app)
		if app.begin_error == nil {
			app.port = async.h3_server_port(&app.listener)
			app.stats = async.h3_server_stats(&app.listener)
		}
		sync.post(&app.ready)
		if app.begin_error != nil {
			return .Done
		}
	}
	// A listener of several sockets ends once its other tasks did: their
	// last one wakes this task.
	if intrinsics.atomic_load(&app.stop) {
		if async.h3_server_cancel(&app.listener) == .Waiting {
			app.cancel_waits += 1
			return .Waiting
		}

		app.others_ended = async.h3_shards_ended(&app.listener)
		async.h3_server_destroy(&app.listener)
		return .Done
	}

	// A listener that closed on its own (a shutdown, a failed socket) is
	// destroyed by its owner like a cancelled one.
	result := async.h3_server_resume(&app.listener)
	if result == .Done {
		async.h3_server_destroy(&app.listener)
	}

	return result
}

h3e_done :: proc(data: rawptr) {
	app := cast(^H3E_App)data
	sync.post(&app.done)
}

// Stops the listener task, waits for it to retire and ends the runtime.
// h3_pool_destroy until it returns nil: while a lane is open the pool's
// keeper serves it, and the first try cancels the keeper and is refused with
// .Task_Busy.
h3e_pool_destroy :: proc(t: ^testing.T, pool: ^async.H3_Pool) {
	error := async.h3_pool_destroy(pool)
	for tries := 0; error == .Task_Busy && tries < 10000; tries += 1 {
		time.sleep(time.Millisecond)
		error = async.h3_pool_destroy(pool)
	}
	testing.expect_value(t, error, nil)
}

h3e_stop :: proc(t: ^testing.T, app: ^H3E_App) {
	intrinsics.atomic_store(&app.stop, true)
	async.h3_server_wake(&app.listener)
	testing.expect(t, sync.sema_wait_with_timeout(&app.done, 10 * time.Second), "the listener retired")
	end_runtime(t, app.r)
	testing.expect(t, async.certificate_destroy(app.store) == nil, "store destroyed")
}

h3e_respond :: proc(l: ^async.H3_Server, request: ^async.H3_Request, q: ^H3E_Req, status: int, length: i64) -> bool {
	method := http.Method.HEAD if request.method == "HEAD" else http.Method.GET
	// Up to the largest body, so a client's own limit is what a test meets.
	if async.exchange_init(&q.x, method, {max_response_body_bytes = http.MAX_BODY_SIZE}, runtime.heap_allocator()) != nil {
		return false
	}
	headers := []http.Header{{"Content-Type", "application/octet-stream"}, {"X-Served-By", "h3"}}
	if async.exchange_respond(&q.x, {status = status, headers = headers, content_length = length}) != nil {
		return false
	}
	if async.h3_respond(l, request.id, &q.x) != nil {
		return false
	}
	q.responded = true

	return true
}

// Submits the body until the exchange pushes back; finishes it once whole.
h3e_submit :: proc(q: ^H3E_Req, total: int, source: []u8) {
	for q.produced < total {
		amount := min(H3E_CHUNK, total - q.produced)
		chunk, error := owned.allocate(amount, runtime.heap_allocator())
		if error != nil {
			return
		}
		if source != nil {
			copy(chunk.data, source[q.produced:q.produced + amount])
		} else {
			for &c, i in chunk.data {
				c = h3e_byte(q.produced + i)
			}
		}
		if async.exchange_submit(&q.x, &chunk) != .Accepted {
			owned.destroy(&chunk)
			return
		}
		q.produced += amount
	}
	if q.x.state == .Producing {
		_ = async.exchange_finish(&q.x)
	}
}

h3e_handler :: proc(l: ^async.H3_Server, request: ^async.H3_Request, user: rawptr) -> async.Resume_Result {
	app := cast(^H3E_App)user
	q := cast(^H3E_Req)request.user
	if q == nil {
		q = new(H3E_Req, runtime.heap_allocator())
		q.app = app
		q.route = h3e_route(request.path)
		q.body = make([dynamic]u8, runtime.heap_allocator())
		request.user = q
		app.requests += 1
		if app.requests <= len(app.peer_ports) {
			app.peer_ports[app.requests - 1] = request.peer.port
		}
		app.scheme_len = copy(app.scheme[:], request.scheme)
	}
	if request.closed {
		app.closed += 1
		if request.reset {
			app.resets += 1
		}
		async.exchange_destroy(&q.x)
		delete(q.body)
		free(q, runtime.heap_allocator())
		request.user = nil
		return .Done
	}

	switch q.route {
	case .Unknown:
		if !q.responded && !h3e_respond(l, request, q, 404, 0) {
			return .Done
		}
		h3e_submit(q, 0, nil)
	case .Udp:
		if !q.responded {
			app.udp_protocol_n = copy(app.udp_protocol[:], request.protocol)
			app.udp_method_n = copy(app.udp_method[:], request.method)
			if !h3e_respond(l, request, q, 501, 0) {
				return .Done
			}
			app.udp_answered = true
		}
		h3e_submit(q, 0, nil)
	case .Hello:
		if !q.responded && !h3e_respond(l, request, q, 200, 6) {
			return .Done
		}
		h3e_submit(q, 6, transmute([]u8)string("hello\n"))
	case .Echo:
		if !q.responded {
			buffer: [4096]u8
			for {
				n, error := async.h3_request_read(l, request.id, buffer[:])
				if n > 0 {
					append(&q.body, ..buffer[:n])
					continue
				}
				if error != .EOF {
					return .Done
				}
				break
			}
			if !h3e_respond(l, request, q, 200, i64(len(q.body))) {
				return .Done
			}
		}
		h3e_submit(q, len(q.body), q.body[:])
	case .Big:
		if !q.responded && !h3e_respond(l, request, q, 200, H3E_BIG) {
			return .Done
		}
		h3e_submit(q, H3E_BIG, nil)
	case .Stall:
		if !q.responded && !h3e_respond(l, request, q, 200, H3E_BIG) {
			return .Done
		}
		if q.produced == 0 {
			// One chunk, never finished: the response stays open.
			chunk, error := owned.allocate(H3E_CHUNK, runtime.heap_allocator())
			if error != nil {
				return .Done
			}
			for &c, i in chunk.data {
				c = h3e_byte(i)
			}
			if async.exchange_submit(&q.x, &chunk) != .Accepted {
				owned.destroy(&chunk)
				return .Done
			}
			q.produced = H3E_CHUNK
		}
	case .Gzip_Stall:
		if !q.responded {
			if async.exchange_init(&q.x, .GET, {}, runtime.heap_allocator()) != nil {
				return .Done
			}
			headers := []http.Header{{"Content-Encoding", "gzip"}}
			if async.exchange_respond(&q.x, {status = 200, headers = headers, content_length = 100}) != nil {
				return .Done
			}
			if async.h3_respond(l, request.id, &q.x) != nil {
				return .Done
			}
			q.responded = true
		}
	case .Gzip:
		if !q.responded {
			for header in request.headers {
				if header.name == "accept-encoding" && strings.contains(header.value, "gzip") {
					app.offered = true
				}
			}
			encoded, _ := async.coding_encode_smaller(.Gzip, transmute([]u8)string(H3E_GZIP_TEXT), runtime.heap_allocator())
			if encoded == nil {
				return .Done
			}
			status := 200
			switch request.path {
			case "/gzip", "/gzip-two":
				append(&q.body, ..encoded)
			case "/gzip-partial":
				// A range of the coded representation.
				status = 206
				append(&q.body, ..encoded[:len(encoded) / 2])
			case "/br-wide":
				append(&q.body, ..WIDE_BROTLI)
			}
			delete(encoded, runtime.heap_allocator())
			if async.exchange_init(&q.x, .GET, {}, runtime.heap_allocator()) != nil {
				return .Done
			}
			headers := []http.Header{{"Content-Encoding", "gzip"}}
			if request.path == "/gzip-two" {
				// Two fields, one coding each: stacked codings.
				headers = []http.Header{{"Content-Encoding", "gzip"}, {"Content-Encoding", "gzip"}}
			}
			if request.path == "/br-wide" {
				headers = []http.Header{{"Content-Encoding", "br"}}
			}
			if async.exchange_respond(&q.x, {status = status, headers = headers, content_length = i64(len(q.body))}) != nil {
				return .Done
			}
			if async.h3_respond(l, request.id, &q.x) != nil {
				return .Done
			}
			q.responded = true
		}
		h3e_submit(q, len(q.body), q.body[:])
	case .Slow:
		if !q.deferring {
			app.open_seen = async.h3_server_open_requests(l)
			app.allocator = request.allocator.procedure != nil && request.allocator.data == app.listener._config.allocator.data
			producer, error := async.h3_request_defer(l, request.id)
			if error != nil {
				return .Done
			}
			q.deferring = true
			job := new(H3E_Job, runtime.heap_allocator())
			job^ = {producer = producer, worked = &q.worked, pause = app.slow_pause if app.slow_pause > 0 else 600 * time.Millisecond}
			e2e_detach(job, h3e_worker)
			return .Waiting
		}
		if !intrinsics.atomic_load(&q.worked) {
			return .Waiting
		}
		if !q.responded && !h3e_respond(l, request, q, 200, 5) {
			return .Done
		}
		h3e_submit(q, 5, transmute([]u8)string("slow\n"))
	case .Bulk:
		if !q.accepted {
			if async.h3_tunnel_accept(l, request.id, 200, nil, &q.tunnel) != nil {
				return .Done
			}
			q.accepted = true
			async.h3_tunnel_attach(&q.tunnel, h3e_bulk_step, q)
		}
	case .Timer:
		if !q.accepted {
			if async.h3_tunnel_accept(l, request.id, 200, nil, &q.tunnel) != nil {
				return .Done
			}
			q.accepted = true
			async.h3_tunnel_attach(&q.tunnel, h3e_timer_step, q)
		}
	case .Defer:
		if !q.deferring {
			producer, error := async.h3_request_defer(l, request.id)
			if error != nil {
				return .Done
			}
			q.deferring = true
			job := new(H3E_Job, runtime.heap_allocator())
			job^ = {producer = producer, worked = &q.worked}
			e2e_detach(job, h3e_worker)
			return .Waiting
		}
		if !intrinsics.atomic_load(&q.worked) {
			return .Waiting
		}
		if !q.responded {
			if !async.is_current_task(&app.task) {
				app.off_task += 1
			}
			if !h3e_respond(l, request, q, 200, 9) {
				return .Done
			}
			app.deferred += 1
		}
		h3e_submit(q, 9, transmute([]u8)string("deferred\n"))
	case .Direct:
		if !q.accepted {
			headers := []http.Header{{"Sec-WebSocket-Protocol", "echo"}}
			if async.h3_tunnel_accept(l, request.id, 200, headers, &q.tunnel) != nil {
				return .Done
			}
			q.accepted = true
		}
		h3e_tunnel_echo(q, &app.direct)
	case .Step:
		if !q.accepted {
			if async.h3_tunnel_accept(l, request.id, 200, nil, &q.tunnel) != nil {
				return .Done
			}
			q.accepted = true
			async.h3_tunnel_attach(&q.tunnel, h3e_step, q)
		}
	case .Abort:
		if !q.responded {
			if !h3e_respond(l, request, q, 200, 100) {
				return .Done
			}
			h3e_submit(q, 5, transmute([]u8)string("abort"))
			_ = async.exchange_cancel(&q.x)
		}
	case .Reset:
		if !q.accepted {
			if async.h3_tunnel_accept(l, request.id, 200, nil, &q.tunnel) != nil {
				return .Done
			}
			q.accepted = true
			async.h3_tunnel_attach(&q.tunnel, h3e_reset_step, q)
		}
	}

	return .Waiting
}

// The /reset tunnel's step: the first byte the peer sends makes it reset the
// stream.
h3e_reset_step :: proc(t: ^async.H3_Server_Tunnel, user: rawptr) -> async.Resume_Result {
	q := cast(^H3E_Req)user
	if !q.finished {
		buffer: [16]u8
		if n, _ := async.h3_tunnel_read(t, buffer[:]); n > 0 {
			q.finished = true
			async.h3_tunnel_reset(t, H3E_RESET_CODE)
		}
	}

	return .Waiting
}

H3E_Job :: struct {
	producer: async.Deferred_Producer,
	worked:   ^bool,
	// How long the work takes; zero: 20 ms.
	pause:    time.Duration,
}

H3E_GZIP_TEXT :: "gzip over HTTP/3, gzip over HTTP/3, gzip over HTTP/3, gzip over HTTP/3, gzip over HTTP/3.\n"

// The /timer tunnel: asks to be stepped 200 ms later and records when it is;
// then asks for a deadline already past and records the next step; then
// finishes.
h3e_timer_step :: proc(t: ^async.H3_Server_Tunnel, user: rawptr) -> async.Resume_Result {
	q := cast(^H3E_Req)user
	app := q.app
	app.timer_steps += 1
	now := time.tick_now()
	switch {
	case app.timer_set == {}:
		app.timer_set = now
		async.h3_tunnel_wake_at(t, async.deadline_after(app.r, 200 * time.Millisecond))
	case app.timer_fired == {}:
		if time.tick_diff(app.timer_set, now) >= 200 * time.Millisecond {
			app.timer_fired = now
			app.past_set = time.tick_now()
			async.h3_tunnel_wake_at(t, async.deadline_after(app.r, 0))
		}
	case app.past_fired == {}:
		app.past_fired = now
		_ = async.h3_tunnel_finish(t)
	case:
		buffer: [64]u8
		for {
			_, error := async.h3_tunnel_read(t, buffer[:])
			if error != nil {
				break
			}
		}
	}

	return .Waiting
}

// Runs off the listener task: marks the work done and completes the Deferred.
h3e_worker :: proc(job: ^H3E_Job) {
	time.sleep(job.pause if job.pause > 0 else 20 * time.Millisecond)
	intrinsics.atomic_store(job.worked, true)
	_ = async.deferred_producer_complete(&job.producer)
	async.deferred_producer_release(&job.producer)
	free(job, runtime.heap_allocator())
	time.sleep(E2E_WORKER_LINGER)
}

// Echoes what the tunnel reads, prefixed with "echo:", and finishes after the
// peer did.
h3e_tunnel_echo :: proc(q: ^H3E_Req, seen: ^H3E_Tunnel_Seen) {
	seen.calls += 1
	if !async.is_current_task(&q.app.task) {
		seen.off_task += 1
	}
	if seen.writable_first < 0 {
		seen.writable_first = async.h3_tunnel_writable(&q.tunnel)
	}
	for {
		for q.out_at < q.out_len {
			n, error := async.h3_tunnel_write(&q.tunnel, q.out[q.out_at:q.out_len])
			if error != nil {
				return
			}
			q.out_at += n
			seen.echoed += n
		}
		q.out_at, q.out_len = 0, 0
		bytes, _ := async.h3_tunnel_readable(&q.tunnel)
		if bytes > 0 && seen.readable_first < 0 {
			seen.readable_first = bytes
		}
		buffer: [64]u8
		n, error := async.h3_tunnel_read(&q.tunnel, buffer[:])
		if n > 0 {
			copy(q.out[:], "echo:")
			q.out_len = 5 + copy(q.out[5:], buffer[:n])
			continue
		}
		if error == .EOF && !q.finished {
			if async.h3_tunnel_finish(&q.tunnel) == nil {
				q.finished = true
				seen.finished = true
			}
		}
		return
	}
}

// The /bulk tunnel's step: echoes every byte as it comes, finishes after the
// peer did. It never asks for a wake-up: only the tunnel's readiness steps it.
h3e_bulk_step :: proc(t: ^async.H3_Server_Tunnel, user: rawptr) -> async.Resume_Result {
	q := cast(^H3E_Req)user
	app := q.app
	for {
		for q.bulk_at < q.bulk_len {
			n, error := async.h3_tunnel_write(t, q.bulk[q.bulk_at:q.bulk_len])
			if error != nil {
				return .Waiting
			}
			q.bulk_at += n
			app.bulk_echoed += n
		}
		q.bulk_at, q.bulk_len = 0, 0
		n, error := async.h3_tunnel_read(t, q.bulk[:])
		if n > 0 {
			q.bulk_len = n
			continue
		}
		if error == .EOF && !q.finished {
			if async.h3_tunnel_finish(t) == nil {
				q.finished = true
				app.bulk_finished = true
			}
		}
		return .Waiting
	}
}

h3e_step :: proc(t: ^async.H3_Server_Tunnel, user: rawptr) -> async.Resume_Result {
	q := cast(^H3E_Req)user
	h3e_tunnel_echo(q, &q.app.step)

	return .Waiting
}

h3e_execute :: proc(command: []string) -> (exit: int, output: string, ok: bool) {
	state, stdout, stderr, err := os.process_exec({command = command}, context.temp_allocator)
	if err != nil || !state.exited {
		return -1, string(stderr), false
	}

	return state.exit_code, strings.concatenate({string(stdout), string(stderr)}, context.temp_allocator), true
}

// curl --http3-only against the facade: a GET, a POST body echoed back, a
// 200 000-byte response the exchange hands over in several windows, a 404 and
// an answer after work on another thread. The test fails, never skips,
// without a curl that speaks HTTP/3.
@(test)
h3_server_serves_curl :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 400 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	work, made := os.make_directory_temp("", "async-h3-curl-*", context.temp_allocator)
	if !testing.expect(t, made == nil, "work directory") {
		return
	}
	defer os.remove_all(work)
	path :: proc(work, name: string) -> string {
		return strings.concatenate({work, "/", name}, context.temp_allocator)
	}
	upload := make([]u8, H3E_UPLOAD, context.temp_allocator)
	for &c, i in upload {
		c = u8((i * 7 + 3) % 251)
	}
	testing.expect(t, os.write_entire_file(path(work, "upload"), upload) == nil, "upload file")

	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	base := fmt.tprintf("https://127.0.0.1:%d", app.port)

	hello := [?]string {
		curl, "--http3-only", "-k", "-sS", "--max-time", "90", "--connect-timeout", "60",
		"-w", "%{http_version} %{response_code}", "-o", "-", fmt.tprintf("%s/hello", base),
	}
	code, output, ok := h3e_execute(hello[:])
	testing.expectf(t, ok && code == 0, "GET curl: %d %s", code, output)
	testing.expectf(t, output == "hello\n3 200", "an HTTP/3 answer: %q", output)

	post := [?]string {
		curl, "--http3-only", "-k", "-sS", "--max-time", "90", "--connect-timeout", "60",
		"--data-binary", strings.concatenate({"@", path(work, "upload")}, context.temp_allocator),
		"-o", path(work, "echoed"), fmt.tprintf("%s/echo", base),
	}
	code, output, ok = h3e_execute(post[:])
	testing.expectf(t, ok && code == 0, "POST curl: %d %s", code, output)
	echoed, read_error := os.read_entire_file_from_path(path(work, "echoed"), context.temp_allocator)
	testing.expectf(t, read_error == nil && len(echoed) == H3E_UPLOAD, "echoed %d bytes", len(echoed))
	testing.expect(t, read_error == nil && string(echoed) == string(upload), "the POST body came back unchanged")

	big := [?]string {
		curl, "--http3-only", "-k", "-sS", "--max-time", "90", "--connect-timeout", "60",
		"-w", "%{http_version} %{response_code} %{size_download}",
		"-o", path(work, "big"), fmt.tprintf("%s/big", base),
	}
	code, output, ok = h3e_execute(big[:])
	testing.expectf(t, ok && code == 0, "big curl: %d %s", code, output)
	testing.expectf(t, output == fmt.tprintf("3 200 %d", H3E_BIG), "big response: %q", output)
	body, big_error := os.read_entire_file_from_path(path(work, "big"), context.temp_allocator)
	same := big_error == nil && len(body) == H3E_BIG
	for c, i in body {
		if !same {
			break
		}
		same = c == h3e_byte(i)
	}
	testing.expect(t, same, "the big body arrived intact")

	others := [?]string {
		curl, "--http3-only", "-k", "-sS", "--max-time", "90", "--connect-timeout", "60",
		"-w", "%{response_code}\n", "-o", "-", fmt.tprintf("%s/missing", base),
		"-o", "-", fmt.tprintf("%s/defer", base),
	}
	code, output, ok = h3e_execute(others[:])
	testing.expectf(t, ok && code == 0, "404 and deferred curl: %d %s", code, output)
	testing.expectf(t, output == "404\ndeferred\n200\n", "a 404 and a deferred answer: %q", output)

	h3e_stop(t, &app)
	testing.expect_value(t, app.requests, 5)
	testing.expect_value(t, app.closed, 5)
	testing.expect_value(t, app.resets, 0)
	testing.expect_value(t, string(app.scheme[:app.scheme_len]), "https")
	testing.expect_value(t, app.deferred, 1)
	testing.expect_value(t, app.off_task, 0)
}

// A listener of two sockets (H3_Server_Config.listeners) on one port serves
// requests on new connections, whichever socket the kernel gives them to, and
// its other task ends with it.
@(test)
h3_server_serves_from_two_listeners_on_one_port :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 150 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {listeners = 2}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer async.cert_pool_destroy(&roots)

	CONNECTIONS :: 6
	for _ in 0 ..< CONNECTIONS {
		pool := new(http3.Pool)
		result: http3.Client_Result
		http3.pool_exchange_request(
			&result,
			pool,
			{net.IP4_Loopback, app.port},
			"synthetic.invalid",
			{method = "GET", target = "/hello", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), 60 * time.Second),
		)
		testing.expectf(t, result.error == .None && result.status == 200, "GET /hello: %v %d", result.error, result.status)
		http3.pool_close(pool)
		free(pool)
	}
	testing.expect_value(t, intrinsics.atomic_load(&app.requests), CONNECTIONS)
	h3e_stop(t, &app)
	// The other listener, cancelled by the first's cancel, may end before that
	// cancel looks or after (a .Waiting answer); either way the first is done
	// only once it ended.
	log.infof("h3_server_cancel answered .Waiting %d times", app.cancel_waits)
	testing.expect(t, app.others_ended, "h3_server_cancel was done before the other listener ended")
}

// A listener nobody talks to sleeps: a handful of resumes in two seconds, not
// one per millisecond. The seconds that passed are measured: a host that
// stalled the sleep allows the listener its ticks for them.
@(test)
h3_server_idle_sleeps :: proc(t: ^testing.T) {
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	began := time.tick_now()
	before := intrinsics.atomic_load(&app.resumes)
	time.sleep(2 * time.Second)
	resumes := intrinsics.atomic_load(&app.resumes) - before
	seconds := max(1, int(time.duration_seconds(time.tick_since(began)) + 0.5))
	log.infof("%d resumes in %d s of silence", resumes, seconds)
	testing.expectf(t, resumes <= 3 + 3 * seconds, "%d resumes in %d s of silence", resumes, seconds)
	h3e_stop(t, &app)
}

// An extended CONNECT whose :protocol is well formed but not websocket
// (RFC 9298's connect-udp) is the handler's to judge, as in Go's net/http: it
// reaches the handler with that protocol, and the handler, which does not
// support it, answers 501 (RFC 9110 section 15.6.2). The capsule's client
// takes the non-2xx answer as a tunnel refused (.Protocol), not a reset.
@(test)
h3_server_extended_connect_other_protocol_reaches_the_handler :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {enable_connect_protocol = true}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(http3.Pool)
	assert(http3.pool_init(pool, {max_lanes = 1}, context.allocator) == .None)

	tunnel := new(http3.Client_Connect)
	deadline := time.time_add(time.now(), 10 * time.Second)
	opened := http3.pool_connect_open(
		pool,
		{net.IP4_Loopback, app.port},
		"synthetic.invalid",
		{method = "CONNECT", protocol = "connect-udp", target = "/udp", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		deadline,
		tunnel,
	)
	testing.expectf(t, opened == .Protocol, "a non-2xx answer refuses the tunnel: %v", opened)
	free(tunnel)

	http3.pool_close(pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)

	testing.expect(t, app.udp_answered, "the handler answered 501")
	testing.expect_value(t, string(app.udp_protocol[:app.udp_protocol_n]), "connect-udp")
	testing.expect_value(t, string(app.udp_method[:app.udp_method_n]), "CONNECT")
	testing.expect_value(t, app.resets, 0)
}

// RFC 9220 tunnels opened by the http/v3 capsule's client: one echoed by the
// handler through h3_tunnel_read/write, one by a step attached to the tunnel
// and run from the listener's stream callback on the listener task.
@(test)
h3_server_tunnels_both_ways :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 150 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {enable_connect_protocol = true}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(http3.Pool)
	assert(http3.pool_init(pool, {max_lanes = 1}, context.allocator) == .None)

	for target in ([]string{"/direct", "/step"}) {
		tunnel := new(http3.Client_Connect)
		defer free(tunnel)
		// A hang guard: 10 s, as it was, was outlasted at load 250.
		deadline := time.time_add(time.now(), 60 * time.Second)
		opened := http3.pool_connect_open(
			pool,
			{net.IP4_Loopback, app.port},
			"synthetic.invalid",
			{method = "CONNECT", protocol = "websocket", target = target, authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			deadline,
			tunnel,
		)
		if !testing.expectf(t, opened == .None, "%s opened: %v", target, opened) {
			continue
		}
		status, headers := http3.client_connect_headers(tunnel)
		testing.expectf(t, status == 200, "%s answered %d", target, status)
		if target == "/direct" {
			// The handler's field, lowercased, then the date every final
			// response carries (RFC 9110 section 6.6.1).
			testing.expect(t, len(headers) == 2 && headers[0].name == "sec-websocket-protocol" && headers[0].value == "echo", "the accept headers, lowercased")
			testing.expect(t, len(headers) == 2 && headers[1].name == "date" && len(headers[1].value) == len("Sun, 06 Nov 1994 08:49:37 GMT"), "the date field")
		}
		stream := http3.client_connect_stream(tunnel)
		sent, wrote := http3.connect_write(stream, transmute([]u8)string("hello"))
		testing.expect(t, wrote == .None && sent == 5, "sent hello")

		received: [dynamic]u8
		defer delete(received)
		ended := false
		finishing := false
		for !ended && time.diff(time.now(), deadline) > 0 {
			if step := http3.client_connect_step(tunnel, deadline); step != .None {
				testing.expectf(t, false, "%s step: %v", target, step)
				break
			}
			buffer: [64]u8
			n, read_status := http3.connect_read(stream, buffer[:])
			if n > 0 {
				append(&received, ..buffer[:n])
			}
			if read_status == .End {
				ended = true
			}
			if !finishing && len(received) >= len("echo:hello") {
				finishing = true
				_ = http3.connect_finish(stream)
			}
		}
		testing.expectf(t, string(received[:]) == "echo:hello", "%s echoed %q", target, string(received[:]))
		testing.expectf(t, ended, "%s ended cleanly", target)
		testing.expect(t, http3.client_connect_open(tunnel), "the tunnel is still the lane's")
		http3.client_connect_detach(tunnel)
	}

	http3.pool_close(pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)

	for seen, i in ([]H3E_Tunnel_Seen{app.direct, app.step}) {
		name := "direct" if i == 0 else "step"
		testing.expectf(t, seen.calls > 0, "%s: ran", name)
		testing.expectf(t, seen.off_task == 0, "%s: always on the listener task (%d off)", name, seen.off_task)
		testing.expectf(t, seen.readable_first == 5, "%s: readable reported %d bytes", name, seen.readable_first)
		testing.expectf(t, seen.writable_first > 0, "%s: writable reported %d", name, seen.writable_first)
		testing.expectf(t, seen.echoed == 10, "%s: echoed %d bytes", name, seen.echoed)
		testing.expectf(t, seen.finished, "%s: finished", name)
	}
	testing.expect_value(t, app.closed, 2)
	testing.expect_value(t, app.resets, 0)
}

// The listener reports the UDP receive buffer it asked for and what the
// system granted. No system grants an unprivileged socket 1 GiB, so a
// listener asking for it sees less granted: the shortfall a host checks for,
// instead of datagrams the kernel dropped in silence.
@(test)
h3_server_stats_report_the_receive_buffer :: proc(t: ^testing.T) {
	app: H3E_App
	r: async.Runtime
	if !h3e_start(t, &app, &r, {receive_buffer_bytes = async.H3_MAX_RECEIVE_BUFFER_BYTES}) {
		return
	}
	defer h3e_stop(t, &app)
	testing.expect_value(t, app.stats.receive_buffer_wanted, async.H3_MAX_RECEIVE_BUFFER_BYTES)
	testing.expectf(
		t,
		app.stats.receive_buffer_granted > 0 && app.stats.receive_buffer_granted < app.stats.receive_buffer_wanted,
		"granted %d of %d",
		app.stats.receive_buffer_granted,
		app.stats.receive_buffer_wanted,
	)
}
