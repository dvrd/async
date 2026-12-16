package async_e2e

// The unified server (src/server.odin) over real loopback sockets: curl over
// HTTP/1.1, HTTP/2 and HTTP/3 against one handler, cleartext HTTP/2 with prior
// knowledge, HTTP/1.1 requests that see request_closed after their response,
// and a shutdown that resets a request still open at its deadline. The
// unified client's tests (client_test.odin) use the same site.

import "base:intrinsics"
import "base:runtime"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import "shared:async/tls"

US_ECHO_BYTES :: 20000
// /slow answers this long after it arrived, from a Deferred another thread
// completes.
US_SLOW :: 100 * time.Millisecond
// /late-head answers this long after it arrived: past UC_HEAD_TIMEOUT, the
// head_timeout of the client that asks, and after that test's other
// exchanges ended (client_test.odin). Scaled with that bound (UC_HEAD_SCALE).
US_LATE_HEAD :: UC_PACED_DOWNLOAD + UC_HEAD_SCALE * 2 * time.Second
// /poll answers this long after it arrived, with a deadline of its own
// (response_deadline) 10 s away.
US_POLL :: time.Second

US_Route :: enum {
	Missing,
	Hello,
	Echo,
	Slow,
	Hold,
	// A head and five of a hundred body bytes, then nothing.
	Part,
	// A head and five of a hundred body bytes, the rest US_LATE_BODY after
	// the request arrived (client_idle_test.odin).
	Late_Body,
	// "trailed" and the trailer x-checksum: abc (HTTP/2 only; response_trailers
	// says .Unsupported_Operation elsewhere).
	Trailers,
	Ws,
	Ws_Strict,
	// As /ws, with an on_close that destroys the session.
	Ws_Destroy,
	// A session the handler keeps past its request: never destroyed until
	// the test does, after the server (US_App.kept).
	Ws_Keep,
	// ub_handler's routes (response_bytes).
	Bytes,
	Big,
	Huge,
	// H1R_STREAM_BYTES as fast as the exchange takes them (http1_rate_test.odin).
	Stream,
	// Like /slow, answered US_LATE_HEAD after it arrived (client_test.odin).
	Late_Head,
	// Like /slow, answered US_POLL after it arrived, past a short
	// response_timeout, under its own response_deadline.
	Poll,
	// The value request_header gives for cookie.
	Cookie,
	// The request's x-padded value in brackets, answered with the field
	// x-padded set to US_PADDED, which carries SP and HTAB at either end.
	Padded,
	// H1_GZIP_TEXT gzip-coded, with Content-Length and Content-Encoding,
	// under the server's coding limit; unencoded when the limit is full.
	Gzip,
	// Holds a Brotli decoder in the server's coding limit until the test
	// destroys it (US_App.coding_held); 503 when the limit refuses it. It
	// passes no limit: in a handler the server's is the default.
	Coding_Hold,
	// "ok", with two set-cookie fields: a=1 and b=2.
	Set_Cookies,
}

// The value /padded sets on its response; the peer receives "padded value".
US_PADDED :: " \tpadded value\t "


// A unified server on its accept task, and what its handler saw.
US_App :: struct {
	r:           ^async.Runtime,
	task:        async.Task,
	server:      async.Server,
	config:      async.Server_Config,
	store:       ^async.Certificate,
	begun:       bool,
	begin_error: async.Error,
	port:        int,
	quic_port:   int,
	h3_stats:    async.H3_Server_Stats,
	ready:       sync.Sema,
	done:        sync.Sema,
	finished:    bool,
	// Per protocol: requests seen, requests closed after their answer, and
	// requests reset.
	requests:    [async.Protocol]int,
	closed:      [async.Protocol]int,
	resets:      [async.Protocol]int,
	// /hold: the handler is waiting; then it saw the request reset.
	hold_open:   bool,
	hold_reset:  bool,
	// Websocket sessions that ended cleanly, per protocol, and requests the
	// policy refused.
	ws_closed:   [async.Protocol]int,
	ws_resets:   [async.Protocol]int,
	ws_refused:  int,
	// The open websocket session, per protocol, while its handler holds it.
	ws_session:  [async.Protocol]^async.WS_Session,
	// /ws-keep's requests, with their sessions, kept past the server.
	kept:        [async.Protocol]^US_Req,
	// The path and upgrade a websocket request's handler read on its closing
	// call, per protocol.
	ws_end_head:   [async.Protocol][64]u8,
	ws_end_head_n: [async.Protocol]int,
	// What response_trailers returned for /trailers, per protocol.
	trailer_error: [async.Protocol]async.Error,
	// What ws_accept returned for a config without on_message, per protocol.
	ws_config_error: [async.Protocol]async.Error,
	// What request_failure returned on a handler's closing call, per
	// protocol, and how many closing calls recorded one (the count is
	// stored last, so it is the flag to wait on).
	failure:       [async.Protocol]async.Error,
	failure_seen:  [async.Protocol]int,
	// The handler; nil is us_handler.
	handler:       async.Handler,
	// ub_handler: the bodies of /big and /huge, and per protocol the answers
	// response_bytes refused, the second answers refused with .Wrong_Phase,
	// and the refusals with .Capacity.
	big:           []u8,
	huge:          []u8,
	bytes_failed:  [async.Protocol]int,
	wrong_phase:   [async.Protocol]int,
	capacity:      [async.Protocol]int,
	// uz_handler, per protocol: the answers response_send refused, and the
	// exchanges exchange_cancel ended after it.
	send_failed:   [async.Protocol]int,
	cancelled:     [async.Protocol]int,
	// up_handler, per protocol: request_peer_identity of /certified and of /anonymous.
	peers:         [async.Protocol][2]async.Peer_Identity,
	// What response_deadline returned for /poll.
	deadline_error: async.Error,
	// /coding-hold: the decoder held in the server's coding limit.
	coding_held:    async.Body_Decoder,
	// uk_handler, per protocol: the closing calls it saw.
	closing:        [async.Protocol]int,
	// uh_handler, per protocol and head (UH_PATHS): what response_send
	// returned, and whether it ran.
	head_error:     [async.Protocol][len(UH_PATHS)]async.Error,
	head_seen:      [async.Protocol][len(UH_PATHS)]bool,
}

// One request's handler state, in request.user.
US_Req :: struct {
	app:      ^US_App,
	route:    US_Route,
	x:        async.Exchange_Body,
	answered: bool,
	body:     [dynamic]u8,
	started:  time.Tick,
	deferred: bool,
	out:      [160]u8,
	session:  async.WS_Session,
	ws:       bool,
	// /stream: the response was sent, and the octets submitted.
	streaming: bool,
	streamed:  int,
}

us_route :: proc(path: string) -> US_Route {
	target := path
	if end := strings.index_byte(target, '?'); end >= 0 {
		target = target[:end]
	}
	switch target {
	case "/hello":
		return .Hello
	case "/echo":
		return .Echo
	case "/slow":
		return .Slow
	case "/ws":
		return .Ws
	case "/ws-strict":
		return .Ws_Strict
	case "/ws-destroy":
		return .Ws_Destroy
	case "/ws-keep":
		return .Ws_Keep
	case "/hold":
		return .Hold
	case "/late-body":
		return .Late_Body
	case "/part":
		return .Part
	case "/trailers":
		return .Trailers
	case "/bytes":
		return .Bytes
	case "/big":
		return .Big
	case "/huge":
		return .Huge
	case "/stream":
		return .Stream
	case "/late-head":
		return .Late_Head
	case "/poll":
		return .Poll
	case "/cookie":
		return .Cookie
	case "/padded":
		return .Padded
	case "/gzip":
		return .Gzip
	case "/set-cookies":
		return .Set_Cookies
	case "/coding-hold":
		return .Coding_Hold
	}

	return .Missing
}

us_protocol_name :: proc(p: async.Protocol) -> string {
	switch p {
	case .HTTP1:
		return "HTTP1"
	case .HTTP2:
		return "H2"
	case .HTTP3:
		return "H3"
	}
	return "?"
}

// A port free for both TCP and UDP on loopback, so one Client reaches the
// server's TCP listener and its HTTP/3 listener at the same port, as on 443.
us_shared_port :: proc() -> int {
	for _ in 0 ..< 32 {
		listener, port := loopback_listener()
		udp, error := net.make_bound_udp_socket(net.IP4_Loopback, port)
		net.close(listener)
		if error == nil {
			net.close(udp)
			return port
		}
	}

	return 0
}

// Completes producer from another thread once delay has passed since
// started by the tick clock the handlers compare with. Not after a plain
// time.sleep(delay): on Linux it sleeps on CLOCK_MONOTONIC, which NTP may run
// up to 500 ppm fast against the CLOCK_MONOTONIC_RAW of tick_now, so a 36 s
// sleep could end before 36 s of ticks had passed. The handler then saw its
// time not yet come, returned .Waiting, and nothing woke it again.
us_complete_after :: proc(producer: async.Deferred_Producer, started: time.Tick, delay: time.Duration) {
	US_Completion :: struct {
		producer: async.Deferred_Producer,
		started:  time.Tick,
		delay:    time.Duration,
	}
	job := new(US_Completion, runtime.heap_allocator())
	job^ = {producer, started, delay}
	e2e_detach(job, proc(job: ^US_Completion) {
		for elapsed := time.tick_since(job.started); elapsed < job.delay; elapsed = time.tick_since(job.started) {
			time.sleep(job.delay - elapsed)
		}
		async.deferred_producer_complete(&job.producer)
		async.deferred_producer_release(&job.producer)
		free(job, runtime.heap_allocator())
	})
}

us_runtime :: proc(r: ^async.Runtime) {
	assert(async.init(r, {workers = 2, task_capacity = 64, io_capacity = 128}) == nil)
	assert(async.start(r) == nil)
}

// TLS with the HTTP/3 test certificate (synthetic.invalid), for TCP and QUIC.
// The handshake's bound is a hang guard (UC_GUARD): the default ten seconds
// do not hold for a client that finishes several handshakes on one starved
// task.
us_tls :: proc(app: ^US_App) -> async.Accept_TLS_Config {
	if app.store == nil {
		store, error := async.certificate_from_pem(H3E_CERT, H3E_KEY, runtime.heap_allocator())
		assert(error == nil)
		app.store = store
	}

	return {get_certificate = e2e_certificate, get_certificate_user = app.store, handshake_timeout = UC_GUARD}
}

us_start :: proc(t: ^testing.T, app: ^US_App, r: ^async.Runtime, config: async.Server_Config) -> bool {
	app.r = r
	app.config = config
	if app.config.endpoint.address == nil {
		app.config.endpoint.address = net.IP4_Loopback
	}
	app.task = {
		data      = app,
		resume    = us_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.server_cancel(&(cast(^US_App)data).server)
		},
		on_done   = proc(data: rawptr) {
			app := cast(^US_App)data
			async.server_destroy(&app.server)
			intrinsics.atomic_store(&app.finished, true)
			sync.post(&app.done)
		},
	}
	assert(async.spawn(r, &app.task) == nil)
	if !testing.expect(t, sync.sema_wait_with_timeout(&app.ready, 5 * time.Second), "the server began") {
		return false
	}

	return testing.expectf(t, app.begin_error == nil && (app.port > 0 || app.quic_port > 0), "server_begin: %v", app.begin_error)
}

// us_start at a port free for both TCP and UDP (us_shared_port), with QUIC at
// the same port when .HTTP3 is offered. Tests run in parallel, so another may
// take the port between the probe and the bind: a bind failure tries another.
us_start_shared :: proc(t: ^testing.T, app: ^US_App, r: ^async.Runtime, config: async.Server_Config) -> bool {
	for _ in 0 ..< 8 {
		port := us_shared_port()
		settings := config
		settings.endpoint = {net.IP4_Loopback, port}
		if .HTTP3 in settings.protocols {
			settings.quic_port = port
		}
		app.r = r
		app.config = settings
		app.task = {
			data      = app,
			resume    = us_resume,
			on_cancel = proc(data: rawptr) -> async.Resume_Result {
				return async.server_cancel(&(cast(^US_App)data).server)
			},
			on_done   = proc(data: rawptr) {
				app := cast(^US_App)data
				async.server_destroy(&app.server)
				intrinsics.atomic_store(&app.finished, true)
				sync.post(&app.done)
			},
		}
		assert(async.spawn(r, &app.task) == nil)
		if !testing.expect(t, sync.sema_wait_with_timeout(&app.ready, 5 * time.Second), "the server began") {
			return false
		}
		if !async.is_network_error(app.begin_error) {
			break
		}
		// The task retires; start over with a fresh record.
		testing.expect(t, sync.sema_wait_with_timeout(&app.done, 5 * time.Second), "the failed server retired")
		app.begun, app.finished, app.begin_error = false, false, {}
	}

	return testing.expectf(t, app.begin_error == nil && app.port > 0, "server_begin: %v", app.begin_error)
}

us_resume :: proc(data: rawptr) -> async.Resume_Result {
	app := cast(^US_App)data
	if !app.begun {
		app.begun = true
		handler := app.handler if app.handler != nil else async.Handler(us_handler)
		app.begin_error = async.server_begin(&app.server, &app.task, app.config, handler, app)
		if app.begin_error != nil {
			sync.post(&app.ready)
			return .Done
		}
		app.port = async.server_port(&app.server)
		app.quic_port = async.server_quic_port(&app.server)
		app.h3_stats = async.server_h3_stats(&app.server)
		sync.post(&app.ready)
	}

	return async.server_resume(&app.server)
}

// Shuts the server down and waits for its task to retire.
us_stop :: proc(t: ^testing.T, app: ^US_App, grace: time.Duration = time.Second) {
	if !intrinsics.atomic_load(&app.finished) {
		async.server_shutdown(&app.server, async.deadline_after(app.r, grace))
	}
	// A hang guard: the server retires at the shutdown's deadline, however
	// late a loaded host runs it.
	retired := sync.sema_wait_with_timeout(&app.done, 30 * time.Second)
	testing.expect(t, retired, "the server retired after its shutdown")
	if !retired {
		_ = async.cancel(app.r, &app.task)
		_ = sync.sema_wait_with_timeout(&app.done, 10 * time.Second)
	}
}

us_end :: proc(t: ^testing.T, app: ^US_App) {
	end_runtime(t, app.r)
	if app.store != nil {
		testing.expect(t, async.certificate_destroy(app.store) == nil, "store destroyed")
	}
}

// Records request_failure on a handler's closing call.
us_record_failure :: proc(app: ^US_App, r: ^async.Server_Request, protocol: async.Protocol) {
	app.failure[protocol] = async.request_failure(r)
	intrinsics.atomic_add(&app.failure_seen[protocol], 1)
}

// Waits, as a hang guard, until the handler recorded a failure on protocol.
us_wait_failure :: proc(t: ^testing.T, app: ^US_App, protocol: async.Protocol) -> bool {
	start := time.tick_now()
	for intrinsics.atomic_load(&app.failure_seen[protocol]) == 0 && time.tick_since(start) < 30 * time.Second {
		time.sleep(time.Millisecond)
	}

	return testing.expectf(t, intrinsics.atomic_load(&app.failure_seen[protocol]) > 0, "%v: the handler saw its request close", protocol)
}

// us_release frees the request state us_handler keeps in r.user. It runs when
// the request closes and before an early .Done, after which the handler is not
// called again.
us_release :: proc(r: ^async.Server_Request, q: ^US_Req) {
	async.exchange_destroy(&q.x)
	delete(q.body)
	free(q, runtime.heap_allocator())
	r.user = nil
}

us_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	q := cast(^US_Req)r.user
	protocol := async.request_protocol(r)
	if async.request_closed(r) {
		if q != nil {
			us_record_failure(app, r, protocol)
			if async.request_reset(r) {
				intrinsics.atomic_add(&app.resets[protocol], 1)
				if q.route == .Hold {
					intrinsics.atomic_store(&app.hold_reset, true)
				}
			} else if q.answered {
				intrinsics.atomic_add(&app.closed[protocol], 1)
			}
			if q.ws {
				// The request's strings stay valid until .Done, after the
				// session ended too.
				head := fmt.bprintf(app.ws_end_head[protocol][:], "%s %s", async.request_path(r), async.request_upgrade(r))
				app.ws_end_head_n[protocol] = len(head)
				// The session's own view: HTTP/2 may see the stream reset after
				// a clean close, when the client drops its exchange.
				if closing, ended := async.ws_session_closed(&q.session); ended && closing.clean {
					intrinsics.atomic_add(&app.ws_closed[protocol], 1)
				}
				if async.request_reset(r) {
					intrinsics.atomic_add(&app.ws_resets[protocol], 1)
				}
				intrinsics.atomic_store(&app.ws_session[protocol], nil)
				if q.route == .Ws_Keep {
					// Kept, session and all: the test destroys it late.
					intrinsics.atomic_store(&app.kept[protocol], q)
					r.user = nil
					return .Done
				}
				async.ws_session_destroy(&q.session)
			}
			us_release(r, q)
		}
		return .Done
	}
	if q == nil {
		q = new(US_Req, runtime.heap_allocator())
		q.app = app
		q.route = us_route(async.request_path(r))
		q.body = make([dynamic]u8, runtime.heap_allocator())
		q.started = time.tick_now()
		r.user = q
		intrinsics.atomic_add(&app.requests[protocol], 1)
	}
	if q.answered {
		// Wait for request_closed.
		return .Waiting
	}

	switch q.route {
	case .Hello:
		text := fmt.bprintf(q.out[:], "%s %s %s", us_protocol_name(protocol), async.request_method(r), async.request_path(r))
		us_answer(w, q, 200, transmute([]u8)text)
	case .Echo:
		if strings.contains(async.request_path(r), "free") {
			assert(async.request_body_min_rate(r, -1) == nil)
		}
		buffer: [4096]u8
		for {
			n, error := async.request_body_read(r, buffer[:])
			switch error {
			case nil:
				append(&q.body, ..buffer[:n])
				continue
			case .Pending:
				return .Waiting
			case .EOF:
			case:
				us_release(r, q)
				return .Done
			}
			break
		}
		us_answer(w, q, 200, q.body[:])
	case .Late_Head:
		if !q.deferred {
			q.deferred = true
			producer, error := async.request_defer(r)
			assert(error == nil)
			us_complete_after(producer, q.started, US_LATE_HEAD)
		}
		if time.tick_since(q.started) < US_LATE_HEAD {
			return .Waiting
		}
		us_answer(w, q, 200, transmute([]u8)string("late"))
	case .Poll:
		if !q.deferred {
			q.deferred = true
			app.deadline_error = async.response_deadline(w, async.deadline_after(app.r, 10 * time.Second))
			producer, error := async.request_defer(r)
			assert(error == nil)
			us_complete_after(producer, q.started, US_POLL)
		}
		if time.tick_since(q.started) < US_POLL {
			return .Waiting
		}
		us_answer(w, q, 200, transmute([]u8)string("polled"))
	case .Slow:
		if !q.deferred {
			q.deferred = true
			producer, error := async.request_defer(r)
			assert(error == nil)
			us_complete_after(producer, q.started, US_SLOW)
		}
		if time.tick_since(q.started) < US_SLOW {
			// Woken before the worker finished: not the completion.
			return .Waiting
		}
		text := fmt.bprintf(q.out[:], "slow %s", us_protocol_name(protocol))
		us_answer(w, q, 200, transmute([]u8)text)
	case .Ws, .Ws_Strict, .Ws_Destroy, .Ws_Keep:
		// /ws accepts any origin; /ws-strict has no origin policy, so a
		// request that carries an Origin is refused with 403.
		policy: async.WS_Accept_Policy
		if q.route != .Ws_Strict {
			policy.origin = proc(origin: string, user: rawptr) -> bool {return true}
		}
		config := async.WS_Session_Config {
			events = {on_message = proc(s: ^async.WS_Session, message: ^async.WS_Message, user: rawptr) {
					_ = async.ws_session_message_send(s, message.kind, message.payload)
				}},
		}
		if q.route == .Ws_Destroy {
			config.events.on_close = proc(s: ^async.WS_Session, close: ^async.WS_Close, user: rawptr) {
				async.ws_session_destroy(s)
			}
		}
		error := async.ws_accept(r, w, policy, &q.session, config)
		switch error {
		case nil:
			q.ws = true
			q.answered = true
			intrinsics.atomic_store(&app.ws_session[protocol], &q.session)
		case .Pending:
		case .Policy_Refused:
			intrinsics.atomic_add(&app.ws_refused, 1)
			q.answered = true
		case:
			us_release(r, q)
			return .Done
		}
	case .Hold:
		intrinsics.atomic_store(&app.hold_open, true)
		return .Waiting
	case .Part:
		assert(async.response_exchange_init(w, &q.x) == nil)
		assert(async.exchange_respond(&q.x, {status = 200, content_length = 100}) == nil)
		chunk, copied := async.owned_copy_bounded(transmute([]u8)string("part\n"), 5)
		assert(copied == nil)
		assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
		assert(async.response_send(w, &q.x) == nil)
		q.answered = true
	case .Trailers:
		body := "trailed"
		assert(async.response_exchange_init(w, &q.x) == nil)
		assert(async.exchange_respond(&q.x, {status = 200, content_length = i64(len(body))}) == nil)
		chunk, copied := async.owned_copy_bounded(transmute([]u8)body, len(body))
		assert(copied == nil)
		assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
		assert(async.response_send(w, &q.x) == nil)
		app.trailer_error[protocol] = async.response_trailers(w, {{"x-checksum", "abc"}})
		assert(async.exchange_finish(&q.x) == nil)
		q.answered = true
	case .Stream:
		return us_stream(r, w, q)
	case .Late_Body:
		return us_late_body(r, w, q)
	case .Cookie:
		value, _ := async.request_header(r, "cookie")
		text := fmt.bprintf(q.out[:], "%s", value)
		us_answer(w, q, 200, transmute([]u8)text)
	case .Padded:
		value, _ := async.request_header(r, "x-padded")
		text := fmt.bprintf(q.out[:], "[%s]", value)
		assert(async.response_exchange_init(w, &q.x) == nil)
		head := async.HTTP_Response_Head {
			status         = 200,
			content_length = i64(len(text)),
			headers        = {{"X-Padded", US_PADDED}},
		}
		assert(async.exchange_respond(&q.x, head) == nil)
		chunk, copied := async.owned_copy_bounded(transmute([]u8)text, len(text))
		assert(copied == nil)
		assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
		assert(async.exchange_finish(&q.x) == nil)
		assert(async.response_send(w, &q.x) == nil)
		q.answered = true
	case .Gzip:
		// An encoder's state (about 800 KB for gzip) is past a request's
		// arena: the handler's own allocator.
		allocator := runtime.heap_allocator()
		encoded, _ := async.coding_encode_smaller(.Gzip, transmute([]u8)string(H1_GZIP_TEXT), allocator, limit = async.request_coding_limit(r))
		defer delete(encoded, allocator)
		body := encoded
		head := async.HTTP_Response_Head {
			status  = 200,
			headers = {{"Content-Encoding", "gzip"}},
		}
		if encoded == nil {
			body, head.headers = transmute([]u8)string(H1_GZIP_TEXT), nil
		}
		head.content_length = i64(len(body))
		assert(async.response_exchange_init(w, &q.x) == nil)
		assert(async.exchange_respond(&q.x, head) == nil)
		chunk, copied := async.owned_copy_bounded(body, len(body))
		assert(copied == nil)
		assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
		assert(async.exchange_finish(&q.x) == nil)
		assert(async.response_send(w, &q.x) == nil)
		q.answered = true
	case .Coding_Hold:
		if async.body_decoder_init(&app.coding_held, {coding = .Brotli}) == nil {
			us_answer(w, q, 200, transmute([]u8)string("held"))
		} else {
			us_answer(w, q, 503, transmute([]u8)string("full"))
		}
	case .Set_Cookies:
		assert(async.response_exchange_init(w, &q.x) == nil)
		head := async.HTTP_Response_Head {
			status         = 200,
			content_length = 2,
			headers        = {{"Set-Cookie", "a=1"}, {"Set-Cookie", "b=2"}},
		}
		assert(async.exchange_respond(&q.x, head) == nil)
		chunk, copied := async.owned_copy_bounded(transmute([]u8)string("ok"), 2)
		assert(copied == nil)
		assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
		assert(async.exchange_finish(&q.x) == nil)
		assert(async.response_send(w, &q.x) == nil)
		q.answered = true
	case .Missing, .Bytes, .Big, .Huge:
		us_answer(w, q, 404, transmute([]u8)string("missing"))
	}

	return .Waiting
}

// A handler with no state of its own: it answers through response_bytes and
// returns .Done at once. /bytes: 201 with x-answer and a body naming the
// protocol and method, from a buffer gone once it returns, then a second
// answer, which must be refused. /big and /huge: app.big and app.huge.
// Anything else: 404 through response_text.
ub_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	protocol := async.request_protocol(r)
	intrinsics.atomic_add(&app.requests[protocol], 1)
	error: async.Error
	switch us_route(async.request_path(r)) {
	case .Bytes:
		out: [64]u8
		text := fmt.bprintf(out[:], "bytes %s %s", us_protocol_name(protocol), async.request_method(r))
		error = async.response_bytes(w, 201, transmute([]u8)text, {{"x-answer", "one-call"}})
		if again := async.response_text(w, 200, "again"); again == .Wrong_Phase {
			intrinsics.atomic_add(&app.wrong_phase[protocol], 1)
		}
	case .Big:
		error = async.response_bytes(w, 200, app.big)
	case .Huge:
		error = async.response_bytes(w, 200, app.huge)
	case .Missing, .Hello, .Echo, .Slow, .Hold, .Part, .Late_Body, .Trailers, .Ws, .Ws_Strict, .Ws_Destroy, .Ws_Keep, .Stream, .Late_Head, .Poll, .Cookie, .Padded, .Gzip, .Set_Cookies, .Coding_Hold:
		error = async.response_text(w, 404, "missing")
	}
	if error != nil {
		intrinsics.atomic_add(&app.bytes_failed[protocol], 1)
	}
	if error == .Capacity {
		intrinsics.atomic_add(&app.capacity[protocol], 1)
	}

	return .Done
}

// A tracking allocator for a server's Server_Config.allocator: it must hold
// nothing once the server retired.
us_expect_no_leaks :: proc(t: ^testing.T, tracking: ^mem.Tracking_Allocator) {
	sync.mutex_lock(&tracking.mutex)
	defer sync.mutex_unlock(&tracking.mutex)
	for _, entry in tracking.allocation_map {
		log.errorf("left allocated: %d bytes at %v", entry.size, entry.location)
	}
	testing.expectf(t, len(tracking.allocation_map) == 0, "nothing left allocated (%d allocations)", len(tracking.allocation_map))
	testing.expectf(t, len(tracking.bad_free_array) == 0, "no bad frees (%d)", len(tracking.bad_free_array))
}

us_answer :: proc(w: ^async.Server_Response, q: ^US_Req, status: int, body: []u8) {
	assert(async.response_exchange_init(w, &q.x) == nil)
	assert(async.exchange_respond(&q.x, {status = status, content_length = i64(len(body))}) == nil)
	if len(body) > 0 {
		chunk, copied := async.owned_copy_bounded(body, len(body))
		assert(copied == nil)
		assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
	}
	assert(async.exchange_finish(&q.x) == nil)
	sent := async.response_send(w, &q.x)
	assert(sent == nil)
	q.answered = true
}

us_count :: proc(counts: ^[async.Protocol]int, p: async.Protocol) -> int {
	return intrinsics.atomic_load(&counts[p])
}

// curl over HTTP/1.1, HTTP/2 and HTTP/3 against one handler on one server:
// each protocol's request reaches it as that protocol, a POST body is read
// through request_body_read, and every answered request saw request_closed
// without a reset. The test fails, never skips, without a curl that speaks
// HTTP/3.
@(test)
server_serves_each_protocol_with_one_handler :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 600 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	work, made := os.make_directory_temp("", "async-server-curl-*", context.temp_allocator)
	if !testing.expect(t, made == nil, "work directory") {
		return
	}
	defer os.remove_all(work)
	upload := make([]u8, US_ECHO_BYTES, context.temp_allocator)
	for &c, i in upload {
		c = u8('a' + (i * 7) % 26)
	}
	upload_path := strings.concatenate({work, "/upload"}, context.temp_allocator)
	testing.expect(t, os.write_entire_file(upload_path, upload) == nil, "upload file")

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, {tls = us_tls(app), protocols = {.HTTP1, .HTTP2, .HTTP3}}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	testing.expect(t, app.quic_port > 0, "an HTTP/3 port")
	flags := [async.Protocol]string {
		.HTTP1 = "--http1.1",
		.HTTP2    = "--http2",
		.HTTP3    = "--http3-only",
	}
	versions := [async.Protocol]string {
		.HTTP1 = "1.1",
		.HTTP2    = "2",
		.HTTP3    = "3",
	}
	for p in async.Protocol {
		port := app.quic_port if p == .HTTP3 else app.port
		base := fmt.tprintf("https://127.0.0.1:%d", port)
		hello := [?]string {
			curl, flags[p], "-k", "-sS", "--max-time", "90", "--connect-timeout", "60",
			"-w", " %{http_version}", "-o", "-", fmt.tprintf("%s/hello", base),
		}
		code, output, ok := h3e_execute(hello[:])
		testing.expectf(t, ok && code == 0, "%v GET: %d %s", p, code, output)
		testing.expectf(
			t,
			output == fmt.tprintf("%s GET /hello %s", us_protocol_name(p), versions[p]),
			"%v answered as itself: %q",
			p,
			output,
		)

		echoed_path := strings.concatenate({work, "/echoed"}, context.temp_allocator)
		post := [?]string {
			curl, flags[p], "-k", "-sS", "--max-time", "90", "--connect-timeout", "60",
			"--data-binary", strings.concatenate({"@", upload_path}, context.temp_allocator),
			"-o", echoed_path, fmt.tprintf("%s/echo", base),
		}
		code, output, ok = h3e_execute(post[:])
		testing.expectf(t, ok && code == 0, "%v POST: %d %s", p, code, output)
		echoed, read_error := os.read_entire_file_from_path(echoed_path, context.temp_allocator)
		testing.expectf(t, read_error == nil && string(echoed) == string(upload), "%v echoed the body (%d bytes)", p, len(echoed))
	}
	us_stop(t, app)
	for p in async.Protocol {
		testing.expectf(t, us_count(&app.requests, p) == 2, "%v: two requests (%d)", p, us_count(&app.requests, p))
		testing.expectf(t, us_count(&app.closed, p) == 2, "%v: both saw request_closed (%d)", p, us_count(&app.closed, p))
		testing.expectf(t, us_count(&app.resets, p) == 0, "%v: none reset (%d)", p, us_count(&app.resets, p))
	}
	us_end(t, app)
}

// A client may split its cookie into one field per crumb over HTTP/2 and
// HTTP/3, as curl does: request_header gives them back as one value joined
// with "; " in field order (RFC 9113 section 8.2.3, RFC 9114 section 4.2.1).
@(test)
server_joins_split_cookie_fields :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 240 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, {tls = us_tls(app), protocols = {.HTTP1, .HTTP2, .HTTP3}}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	for p in ([]async.Protocol{.HTTP2, .HTTP3}) {
		port := app.quic_port if p == .HTTP3 else app.port
		command := [?]string {
			curl, "--http3-only" if p == .HTTP3 else "--http2", "-k", "-sS", "--max-time", "90", "--connect-timeout", "60",
			"-H", "cookie: a=1", "-H", "x-between: 1", "-H", "cookie: b=2",
			fmt.tprintf("https://127.0.0.1:%d/cookie", port),
		}
		code, output, ok := h3e_execute(command[:])
		testing.expectf(t, ok && code == 0, "%v curl: %d %s", p, code, output)
		testing.expectf(t, output == "a=1; b=2", "%v: one cookie value: %q", p, output)
	}
	us_stop(t, app)
	us_end(t, app)
}

// A field value a handler sets with SP and HTAB at either end goes out
// without them over each protocol (RFC 9110 section 5.5), where HTTP/2 and
// HTTP/3 would otherwise make it malformed (RFC 9113 section 8.2.1, RFC 9114
// section 4.2): curl receives "padded value" and the response itself.
@(test)
server_trims_padded_response_values_over_each_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, {tls = us_tls(app), protocols = {.HTTP1, .HTTP2, .HTTP3}}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	flags := [async.Protocol]string {
		.HTTP1 = "--http1.1",
		.HTTP2    = "--http2",
		.HTTP3    = "--http3-only",
	}
	for p in async.Protocol {
		port := app.quic_port if p == .HTTP3 else app.port
		command := [?]string {
			curl, flags[p], "-k", "-sS", "--max-time", "90", "--connect-timeout", "60", "-D", "-",
			"-H", "x-padded: v", fmt.tprintf("https://127.0.0.1:%d/padded", port),
		}
		code, output, ok := h3e_execute(command[:])
		testing.expectf(t, ok && code == 0, "%v curl: %d %s", p, code, output)
		lower := strings.to_lower(output, context.temp_allocator)
		testing.expectf(t, strings.contains(lower, "\r\nx-padded: padded value\r\n"), "%v: the value went out trimmed: %q", p, output)
		testing.expectf(t, strings.has_suffix(output, "\r\n\r\n[v]"), "%v: answered: %q", p, output)
	}
	us_stop(t, app)
	for p in async.Protocol {
		testing.expectf(t, us_count(&app.resets, p) == 0, "%v: none reset (%d)", p, us_count(&app.resets, p))
	}
	us_end(t, app)
}

// A client that sends expect: 100-continue waits for a 100 (Continue) before it
// sends the body (RFC 9110 section 10.1.1). curl waits up to its
// --expect100-timeout, here past its --max-time: over each protocol the POST
// is answered, which it can only be when the 100 came. Both times are hang
// guards, as is --connect-timeout, which also bounds curl's QUIC handshake
// (10 s without it, which a loaded host can pass).
@(test)
server_answers_expect_continue_over_each_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	work, made := os.make_directory_temp("", "async-server-expect-*", context.temp_allocator)
	if !testing.expect(t, made == nil, "work directory") {
		return
	}
	defer os.remove_all(work)
	upload := make([]u8, US_ECHO_BYTES, context.temp_allocator)
	for &c, i in upload {
		c = u8('a' + (i * 5) % 26)
	}
	upload_path := strings.concatenate({work, "/upload"}, context.temp_allocator)
	testing.expect(t, os.write_entire_file(upload_path, upload) == nil, "upload file")

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, {tls = us_tls(app), protocols = {.HTTP1, .HTTP2, .HTTP3}}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	flags := [async.Protocol]string {
		.HTTP1 = "--http1.1",
		.HTTP2    = "--http2",
		.HTTP3    = "--http3-only",
	}
	for p in async.Protocol {
		port := app.quic_port if p == .HTTP3 else app.port
		echoed_path := strings.concatenate({work, "/echoed"}, context.temp_allocator)
		post := [?]string {
			curl, flags[p], "-k", "-sS", "--max-time", "90", "--connect-timeout", "60", "--expect100-timeout", "1000",
			"-H", "Expect: 100-continue", "-w", "%{response_code}",
			"--data-binary", strings.concatenate({"@", upload_path}, context.temp_allocator),
			"-o", echoed_path, fmt.tprintf("https://127.0.0.1:%d/echo", port),
		}
		code, output, ok := h3e_execute(post[:])
		testing.expectf(t, ok && code == 0 && output == "200", "%v POST: %d %s", p, code, output)
		echoed, read_error := os.read_entire_file_from_path(echoed_path, context.temp_allocator)
		testing.expectf(t, read_error == nil && string(echoed) == string(upload), "%v echoed the body (%d bytes)", p, len(echoed))
	}
	us_stop(t, app)
	us_end(t, app)
}

// Server_Config.no_continue reaches every protocol: no 100 (Continue) comes,
// so curl sends the body only once its --expect100-timeout (2 s) ran out, and
// the POST is still answered.
@(test)
server_no_continue_sends_no_100_over_each_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	work, made := os.make_directory_temp("", "async-server-no-continue-*", context.temp_allocator)
	if !testing.expect(t, made == nil, "work directory") {
		return
	}
	defer os.remove_all(work)
	upload := make([]u8, US_ECHO_BYTES, context.temp_allocator)
	for &c, i in upload {
		c = u8('a' + (i * 7) % 26)
	}
	upload_path := strings.concatenate({work, "/upload"}, context.temp_allocator)
	testing.expect(t, os.write_entire_file(upload_path, upload) == nil, "upload file")

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, {tls = us_tls(app), protocols = {.HTTP1, .HTTP2, .HTTP3}, no_continue = true}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	flags := [async.Protocol]string {
		.HTTP1 = "--http1.1",
		.HTTP2    = "--http2",
		.HTTP3    = "--http3-only",
	}
	for p in async.Protocol {
		port := app.quic_port if p == .HTTP3 else app.port
		echoed_path := strings.concatenate({work, "/echoed"}, context.temp_allocator)
		post := [?]string {
			curl, flags[p], "-k", "-sS", "--max-time", "90", "--connect-timeout", "60", "--expect100-timeout", "2",
			"-H", "Expect: 100-continue", "-w", "%{response_code}",
			"--data-binary", strings.concatenate({"@", upload_path}, context.temp_allocator),
			"-o", echoed_path, fmt.tprintf("https://127.0.0.1:%d/echo", port),
		}
		start := time.tick_now()
		code, output, ok := h3e_execute(post[:])
		elapsed := time.tick_since(start)
		testing.expectf(t, ok && code == 0 && output == "200", "%v POST: %d %s", p, code, output)
		testing.expectf(t, elapsed >= 1900 * time.Millisecond, "%v: the body waited out the client's timer (%v)", p, elapsed)
		echoed, read_error := os.read_entire_file_from_path(echoed_path, context.temp_allocator)
		testing.expectf(t, read_error == nil && string(echoed) == string(upload), "%v echoed the body (%d bytes)", p, len(echoed))
	}
	us_stop(t, app)
	us_end(t, app)
}

// Cleartext: HTTP/1.1 with keep-alive, where each request sees request_closed
// after its response, and HTTP/2 with prior knowledge when the server speaks
// nothing else.
@(test)
server_cleartext_http1_and_prior_knowledge_http2 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl)
	if !has_curl {
		return
	}

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if us_start(t, app, &r, {}) {
		base := fmt.tprintf("http://127.0.0.1:%d", app.port)
		// Three requests on one connection.
		command := [?]string {
			curl, "--http1.1", "-sS", "--max-time", "15", "-w", " %{num_connects}\n",
			fmt.tprintf("%s/hello?1", base), fmt.tprintf("%s/hello?2", base), fmt.tprintf("%s/missing", base),
		}
		code, output, ok := h3e_execute(command[:])
		testing.expectf(t, ok && code == 0, "curl: %d %s", code, output)
		testing.expectf(
			t,
			output == "HTTP1 GET /hello?1 1\nHTTP1 GET /hello?2 0\nmissing 0\n",
			"three answers over one connection: %q",
			output,
		)
	}
	us_stop(t, app)
	testing.expect_value(t, us_count(&app.requests, .HTTP1), 3)
	testing.expect_value(t, us_count(&app.closed, .HTTP1), 3)
	testing.expect_value(t, us_count(&app.resets, .HTTP1), 0)
	end_runtime(t, &r)

	r2: async.Runtime
	us_runtime(&r2)
	h2 := new(US_App, runtime.heap_allocator())
	defer free(h2, runtime.heap_allocator())
	if us_start(t, h2, &r2, {protocols = {.HTTP2}}) {
		command := [?]string {
			curl, "--http2-prior-knowledge", "-sS", "--max-time", "15", "-w", " %{http_version}",
			fmt.tprintf("http://127.0.0.1:%d/hello", h2.port),
		}
		code, output, ok := h3e_execute(command[:])
		testing.expectf(t, ok && code == 0, "curl: %d %s", code, output)
		testing.expectf(t, output == "H2 GET /hello 2", "prior knowledge: %q", output)
	}
	us_stop(t, h2)
	testing.expect_value(t, us_count(&h2.closed, .HTTP2), 1)
	end_runtime(t, &r2)
}

// A finished HTTP/2 response ends its stream on the DATA frame that carries
// its last octet, not on a separate empty DATA frame the server writes later.
// A client that has the whole body therefore has the stream's end, and when
// it closes the connection right away, as curl does once it has a body of
// the declared length, the request still closes without a reset. Before,
// on Linux under load, the close sometimes came before the empty frame was
// written, and the request ended reset with .Peer_Closed.
@(test)
server_h2_ends_a_response_on_its_last_data_frame :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if us_start(t, app, &r, {protocols = {.HTTP2}}) {
		p := h2i_dial(app.port)
		HELLO :: "\x00\x00\x15\x01\x05\x00\x00\x00\x01" + "\x82\x86\x04\x06/hello\x01\x09localhost"
		testing.expect(t, h2i_send(p, H2I_PREFACE + H2I_SETTINGS + HELLO), "the request was sent")
		began := time.tick_now()
		for !p.eof && !h2i_ended(p, 1) && time.tick_since(began) < 5 * time.Second {
			h2i_pump(p)
		}
		ended := h2i_ended(p, 1)
		data, frames := p.data, p.frames[0]
		h2i_close(p)
		testing.expect(t, ended, "the stream ended")
		testing.expectf(t, data == len("H2 GET /hello"), "the whole body arrived (%d octets)", data)
		testing.expectf(t, frames == 1, "one DATA frame carried the body and the end (%d DATA frames)", frames)
	}
	us_stop(t, app)
	testing.expect_value(t, us_count(&app.requests, .HTTP2), 1)
	testing.expect_value(t, us_count(&app.closed, .HTTP2), 1)
	testing.expect_value(t, us_count(&app.resets, .HTTP2), 0)
	end_runtime(t, &r)
}

// response_deadline on HTTP/2: a handler that answers later than the
// server's response_timeout keeps its request under a deadline of its own.
@(test)
server_response_deadline_outwaits_the_h2_response_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if us_start(t, app, &r, {protocols = {.HTTP2}, http2 = {response_timeout = 300 * time.Millisecond}}) {
		cl: H2E_Client
		h2e_client_init(&cl, app.port)
		st := h2e_client_open(&cl, "GET", "/poll", true)
		testing.expect(t, st != nil, "opened the GET")
		if st != nil {
			testing.expect(t, h2e_client_until(&cl, st, h2e_ended, 10 * time.Second), "the stream ended")
			testing.expect(t, !st.reset, "not reset")
			testing.expect_value(t, st.status, 200)
			testing.expect_value(t, string(st.data[:]), "polled")
		}
		h2e_client_destroy(&cl)
	}
	us_stop(t, app)
	testing.expect_value(t, app.deadline_error, nil)
	testing.expect_value(t, us_count(&app.resets, .HTTP2), 0)
	end_runtime(t, &r)
}

// A shutdown lets a request still open at its deadline be reset: its handler
// sees request_closed with request_reset, and the server finishes. /hold is
// never answered and no timer of the server ends it, so only the shutdown's
// deadline lets the server retire within us_stop's hang guard.
@(test)
server_shutdown_resets_what_is_open_at_its_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, {}) {
		us_stop(t, app)
		end_runtime(t, &r)
		return
	}
	client, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(dialed == nil)
	request := "GET /hold HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
	_, sent := net.send_tcp(client, transmute([]u8)request)
	testing.expect(t, sent == nil, "the request went out")
	start := time.tick_now()
	for !intrinsics.atomic_load(&app.hold_open) && time.tick_since(start) < 30 * time.Second {
		time.sleep(time.Millisecond)
	}
	testing.expect(t, intrinsics.atomic_load(&app.hold_open), "the handler holds the request")

	us_stop(t, app, 200 * time.Millisecond)
	testing.expect(t, intrinsics.atomic_load(&app.hold_reset), "the held request was reset")
	net.close(client)
	end_runtime(t, &r)
}

// The unified server reports what its HTTP/3 listeners asked the system for
// as their UDP receive buffer, and the smallest buffer one of them was
// granted. No system grants an unprivileged socket 1 GiB, so a server asking
// for it sees less granted, as a host checks for.
@(test)
server_h3_stats_report_the_receive_buffer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	config := async.Server_Config {
		tls       = us_tls(app),
		protocols = {.HTTP1, .HTTP3},
		http3     = {listeners = 2, receive_buffer_bytes = async.H3_MAX_RECEIVE_BUFFER_BYTES},
	}
	if !us_start(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	stats := app.h3_stats
	testing.expect_value(t, stats.receive_buffer_wanted, async.H3_MAX_RECEIVE_BUFFER_BYTES)
	testing.expectf(
		t,
		stats.receive_buffer_granted > 0 && stats.receive_buffer_granted < stats.receive_buffer_wanted,
		"granted %d of %d",
		stats.receive_buffer_granted,
		stats.receive_buffer_wanted,
	)
	us_stop(t, app)
	us_end(t, app)
	testing.expect_value(t, async.server_h3_stats(nil), async.H3_Server_Stats{})
}

// A cancelled server waits for every HTTP/3 listener of its port before it
// reports .Done: the ones on other workers end on their own tasks and wake
// the accept task, and server_destroy finds them gone.
@(test)
server_cancel_waits_for_every_http3_listener :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	config := async.Server_Config {
		tls       = us_tls(app),
		protocols = {.HTTP1, .HTTP3},
		http3     = {listeners = 2},
	}
	if !us_start(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	testing.expect(t, app.quic_port > 0, "an HTTP/3 port")
	testing.expect(t, async.cancel(&r, &app.task) == nil, "the server was cancelled")
	retired := sync.sema_wait_with_timeout(&app.done, 30 * time.Second)
	testing.expect(t, retired, "the cancelled server retired")
	us_end(t, app)
}

// request_failure of a request the shutdown reset at its deadline is
// .Host_Cancelled on every protocol: /hold is open on each, and the server
// stops 200 ms after the shutdown began.
@(test)
server_shutdown_failure_is_host_cancelled_on_every_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !uc_site_start(t, site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		uc_site_stop(t, site)
		return
	}
	app := &site.app
	port := app.port
	dial := uc_dial(port, &site.roots)
	configs := [?]async.Client_Config {
		{dial = dial, protocols = {.HTTP1}},
		{dial = dial, protocols = {.HTTP2}},
		{dial = dial, protocols = {.HTTP3}, h3_pool = &site.pool},
	}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/hold", timeout = -1},
		{client = 1, method = .GET, path = "/hold", timeout = -1},
		{client = 2, method = .GET, path = "/hold", timeout = -1},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	stopping := thread.create_and_start_with_poly_data(app, proc(app: ^US_App) {
		start := time.tick_now()
		for time.tick_since(start) < 30 * time.Second {
			if intrinsics.atomic_load(&app.requests[.HTTP1]) > 0 && intrinsics.atomic_load(&app.requests[.HTTP2]) > 0 && intrinsics.atomic_load(&app.requests[.HTTP3]) > 0 {
				break
			}
			time.sleep(time.Millisecond)
		}
		async.server_shutdown(&app.server, async.deadline_after(app.r, 200 * time.Millisecond))
	})
	uc_run(t, &run, &r)
	thread.join(stopping)
	thread.destroy(stopping)
	uc_free(&run)
	uc_site_stop(t, site)
	for p in ([]async.Protocol{.HTTP1, .HTTP2, .HTTP3}) {
		if us_wait_failure(t, app, p) {
			testing.expectf(t, app.failure[p] == .Host_Cancelled, "%v: request_failure after the shutdown deadline: %v", p, app.failure[p])
		}
	}
}

// A request nobody answers ends at its server's timer: request_failure is
// .Deadline_Exceeded, over HTTP/3 (request_timeout) as over HTTP/2
// (response_timeout).
@(test)
server_request_timeout_reads_deadline_exceeded :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	for protocol in ([]async.Protocol{.HTTP2, .HTTP3}) {
		r: async.Runtime
		site := new(UC_Site, runtime.heap_allocator())
		defer free(site, runtime.heap_allocator())
		us_runtime(&r)
		if added, roots_error := async.cert_pool_parse(&site.roots, H3E_CERT); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		assert(async.h3_pool_init(&site.pool, {}) == nil)
		config := async.Server_Config {
			tls       = us_tls(&site.app),
			protocols = {.HTTP1, .HTTP2, .HTTP3},
			http2    = {response_timeout = 300 * time.Millisecond},
			http3     = {request_timeout = 300 * time.Millisecond},
		}
		if !us_start_shared(t, &site.app, &r, config) {
			uc_site_stop(t, site)
			return
		}
		app := &site.app
		dial := uc_dial(app.port, &site.roots)
		configs := [?]async.Client_Config{{dial = dial, protocols = {protocol}, h3_pool = &site.pool}}
		jobs := [?]UC_Job{{client = 0, method = .GET, path = "/hold", timeout = 10 * time.Second}}
		run := UC_Runner {
			port    = app.port,
			configs = configs[:],
			jobs    = jobs[:],
		}
		uc_run(t, &run, &r)
		testing.expectf(t, jobs[0].error != nil, "%v: the held request did not succeed", protocol)
		if us_wait_failure(t, app, protocol) {
			testing.expectf(t, app.failure[protocol] == .Deadline_Exceeded, "%v: request_failure after the timer: %v", protocol, app.failure[protocol])
		}
		uc_free(&run)
		uc_site_stop(t, site)
	}
}

// Sends bytes on a raw TCP connection to the server and reads what comes back
// until the server closes.
us_raw_exchange :: proc(t: ^testing.T, port: int, request: string, received: []u8) -> int {
	client, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return 0
	}
	defer e2e_close_tcp(client)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	_, sent := net.send_tcp(client, transmute([]u8)request)
	testing.expectf(t, sent == nil, "send: %v", sent)
	got := 0
	for got < len(received) {
		n, error := net.recv_tcp(client, received[got:])
		if n <= 0 || error != nil {
			break
		}
		got += n
	}
	return got
}

// Server_Config.max_encoders caps the heavy codecs the handlers run at once,
// through request_coding_limit and by default: with a Brotli decoder held by
// a handler that passed no limit, a response the handler would compress goes
// out unencoded, and once it is released the next is encoded again. A
// handler's codecs with no limit were not counted.
@(test)
server_sends_a_response_unencoded_past_its_coding_limit :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, {protocols = {.HTTP1}, max_encoders = 1}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	received: [4096]u8
	gzip :: "GET /gzip HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	n := us_raw_exchange(t, app.port, gzip, received[:])
	testing.expectf(t, strings.contains(string(received[:n]), "Content-Encoding: gzip"), "encoded under the limit: %q", string(received[:n]))

	n = us_raw_exchange(t, app.port, "GET /coding-hold HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", received[:])
	testing.expectf(t, strings.has_prefix(string(received[:n]), "HTTP/1.1 200"), "the encoder is held: %q", string(received[:n]))
	n = us_raw_exchange(t, app.port, gzip, received[:])
	answer := string(received[:n])
	testing.expectf(t, !strings.contains(answer, "Content-Encoding"), "unencoded past the limit: %q", answer)
	testing.expectf(t, strings.has_suffix(answer, H1_GZIP_TEXT), "the plain body: %q", answer)

	async.body_decoder_destroy(&app.coding_held)
	n = us_raw_exchange(t, app.port, gzip, received[:])
	testing.expectf(t, strings.contains(string(received[:n]), "Content-Encoding: gzip"), "encoded again: %q", string(received[:n]))
	us_stop(t, app)
	us_end(t, app)
}

// A plaintext HTTP request sent to the TLS listener is answered as Go's
// net/http answers it, a 400 the client can show; other bytes that are not
// TLS still get the unexpected_message alert.
@(test)
server_answers_plaintext_http_on_its_tls_port_with_a_400 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, {tls = us_tls(app), protocols = {.HTTP1, .HTTP2}}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	received: [512]u8
	n := us_raw_exchange(t, app.port, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", received[:])
	testing.expect_value(
		t,
		string(received[:n]),
		"HTTP/1.0 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nClient sent an HTTP request to an HTTPS server.\n",
	)
	n = us_raw_exchange(t, app.port, "XXXXX / HTTP/1.1\r\n\r\n", received[:])
	testing.expect_value(t, string(received[:n]), "\x15\x03\x03\x00\x02\x02\x0a")
	us_stop(t, app)
	testing.expect_value(t, us_count(&app.requests, .HTTP1), 0)
	us_end(t, app)
}

// A websocket client over one protocol, on its own task: HTTP/1.1 through
// ws_dial_*, HTTP/2 through ws_connect_h2 on its own H2_Client, HTTP/3
// through ws_connect_h3 on a pool. It sends one text, closes once the echo
// came back, and records what it saw.
USW_Client :: struct {
	r:         ^async.Runtime,
	task:      async.Task,
	protocol:  async.Protocol,
	port:      int,
	path:      string,
	origin:    string,
	roots:     ^async.Cert_Pool,
	pool:      ^async.H3_Pool,
	alpn:      [1]string,
	stream:    async.Stream,
	dial:      async.WS_Dial,
	h2:        async.H2_Client,
	x:         async.H2_Exchange,
	tunnel:    async.H3_Client_Tunnel,
	session:   async.WS_Session,
	started:   bool,
	h2_on:     bool,
	connected: bool,
	ended:     bool,
	failed:    bool,
	// Keep the session open after the echo (it never closes it itself);
	// echoed is set once the echo came back.
	hold:      bool,
	echoed:    bool,
	// Results.
	status:    int,
	sent:      [32]u8,
	sent_n:    int,
	echo:      [32]u8,
	echo_n:    int,
	close:     async.WS_Close,
	closed:    bool,
	error:     async.Error,
	finished:  sync.Sema,
}

usw_events :: proc(c: ^USW_Client) -> async.WS_Events {
	return {
		on_message = proc(s: ^async.WS_Session, message: ^async.WS_Message, user: rawptr) {
			c := cast(^USW_Client)user
			c.echo_n = copy(c.echo[:], message.payload)
			if c.hold {
				intrinsics.atomic_store(&c.echoed, true)
				return
			}
			_ = async.ws_session_close(s, 1000, "done")
		},
		on_close = proc(s: ^async.WS_Session, close: ^async.WS_Close, user: rawptr) {
			c := cast(^USW_Client)user
			c.close, c.closed = close^, true
		},
		user = c,
	}
}

usw_dial :: proc(c: ^USW_Client) -> async.Dial_Config {
	return {
		host     = "127.0.0.1",
		port     = c.port,
		deadline = async.deadline_after(c.r, 15 * time.Second),
		tls      = async.Dial_TLS{server_name = "synthetic.invalid", root_cas = c.roots, next_protos = c.alpn[:] if c.protocol == .HTTP2 else nil},
	}
}

usw_options :: proc(c: ^USW_Client) -> async.WS_Client_Options {
	return {authority = "synthetic.invalid", path = c.path, origin = c.origin}
}

usw_send :: proc(c: ^USW_Client) {
	text := fmt.bprintf(c.sent[:], "hello over %s", us_protocol_name(c.protocol))
	c.sent_n = len(text)
	if error := async.ws_session_message_send(&c.session, .Text, transmute([]u8)text); error != nil {
		c.error = error
	}
}

usw_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^USW_Client)data
	switch c.protocol {
	case .HTTP1:
		if !c.started {
			c.started = true
			config := async.WS_Dial_Config {
				dial    = usw_dial(c),
				options = usw_options(c),
				session = {events = usw_events(c)},
			}
			if error := async.ws_dial_begin(&c.dial, &c.task, &c.stream, config); error != nil {
				c.error, c.failed = error, true
				return .Done
			}
		}
		if !c.connected && !c.failed {
			error := async.ws_dial_finish(&c.dial, &c.session)
			if error == .Pending {
				wait := async.ws_dial_wait(&c.dial)
				if wait == .Pending {
					return .Waiting
				}
				if wait == nil {
					return .Yield
				}
				error = wait
			}
			c.status = async.ws_dial_status(&c.dial)
			async.ws_dial_destroy(&c.dial)
			if error != nil {
				c.error, c.failed = error, true
				async.stream_abort(&c.stream)
			} else {
				c.connected = true
				usw_send(c)
			}
		}
		if c.failed {
			_ = async.stream_drive(&c.stream)
			if async.stream_quiescent(&c.stream) {
				return .Done
			}
			return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
		}
		result := async.ws_session_resume(&c.session)
		if result == .Done {
			async.ws_session_destroy(&c.session)
			c.ended = true
		}
		return result
	case .HTTP2:
		if !c.started {
			c.started = true
			if error := async.dial_begin(&c.stream, &c.task, usw_dial(c)); error != nil {
				c.error, c.failed = error, true
				return .Done
			}
		}
		if !c.h2_on {
			_ = async.stream_drive(&c.stream)
			error := async.dial_finish(&c.stream)
			if error == .Pending {
				return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
			}
			if error == nil {
				error = async.h2_client_begin(&c.h2, &c.task, &c.stream, {})
			}
			if error != nil {
				c.error, c.failed = error, true
				async.stream_abort(&c.stream)
				return .Done
			}
			c.h2_on = true
		}
		if !c.connected && !c.ended {
			error := async.ws_connect_h2(&c.h2, &c.x, usw_options(c), &c.session, {events = usw_events(c)})
			if error == .Pending {
				return async.h2_client_resume(&c.h2)
			}
			if error != nil {
				c.error, c.ended = error, true
				_ = async.h2_client_shutdown(&c.h2, {})
				return async.h2_client_resume(&c.h2)
			}
			c.connected = true
			usw_send(c)
		}
		if c.connected && !c.ended {
			result := async.ws_session_resume(&c.session)
			if result != .Done {
				return result
			}
			async.ws_session_destroy(&c.session)
			async.h2_exchange_destroy(&c.x)
			c.ended = true
			_ = async.h2_client_shutdown(&c.h2, {})
		}
		return async.h2_client_resume(&c.h2)
	case .HTTP3:
		if !c.started {
			c.started = true
			error := async.ws_connect_h3(c.pool, &c.tunnel, &c.task, usw_options(c), usw_dial(c), &c.session, {events = usw_events(c)})
			if error != nil {
				c.error, c.failed = error, true
				return .Done
			}
			c.connected = true
			usw_send(c)
		}
		result := async.ws_session_resume(&c.session)
		if result == .Done {
			async.ws_session_destroy(&c.session)
			c.ended = true
		}
		return result
	}

	return .Done
}

usw_start :: proc(c: ^USW_Client, r: ^async.Runtime) {
	c.r = r
	c.alpn = {async.ALPN_H2}
	c.task = {
		data      = c,
		resume    = usw_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			c := cast(^USW_Client)data
			if c.connected && !c.ended {
				if result := async.ws_session_cancel(&c.session); result != .Done {
					return result
				}
				async.ws_session_destroy(&c.session)
				if c.protocol == .HTTP2 {
					async.h2_exchange_destroy(&c.x)
				}
				c.ended = true
			}
			if c.h2_on {
				return async.h2_client_cancel(&c.h2)
			}
			if c.protocol != .HTTP3 && c.started {
				async.ws_dial_destroy(&c.dial)
				async.stream_abort(&c.stream)
				_ = async.stream_drive(&c.stream)
				if !async.stream_quiescent(&c.stream) {
					return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
				}
			}
			return .Done
		},
		on_done   = proc(data: rawptr) {
			c := cast(^USW_Client)data
			if c.h2_on {
				async.h2_client_destroy(&c.h2)
			}
			if c.protocol != .HTTP3 && c.started {
				async.stream_destroy(&c.stream)
			}
			sync.post(&c.finished)
		},
	}
	assert(async.spawn(r, &c.task) == nil)
}

usw_wait :: proc(t: ^testing.T, c: ^USW_Client) {
	finished := sync.sema_wait_with_timeout(&c.finished, 30 * time.Second)
	testing.expectf(t, finished, "the %v websocket client finished", c.protocol)
	if !finished {
		_ = async.cancel(c.r, &c.task)
		_ = sync.sema_wait_with_timeout(&c.finished, 10 * time.Second)
	}
}

// ws_accept over each protocol at one port: the HTTP/1.1
// upgrade hands its Stream to the session, HTTP/2 and HTTP/3 accept extended
// CONNECT (Server_Config.websocket); every session echoes and closes cleanly,
// and its handler sees request_closed with the session ended cleanly. A
// request the policy refuses is answered 403.
@(test)
server_accepts_websockets_over_each_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	config := async.Server_Config {
		tls       = us_tls(app),
		protocols = {.HTTP1, .HTTP2, .HTTP3},
		websocket = true,
	}
	if !us_start_shared(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	roots := new(async.Cert_Pool, runtime.heap_allocator())
	defer free(roots, runtime.heap_allocator())
	if added, roots_error := async.cert_pool_parse(roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	port := app.port
	pool := new(async.H3_Pool, runtime.heap_allocator())
	defer free(pool, runtime.heap_allocator())
	assert(async.h3_pool_init(pool, {}) == nil)

	clients := new([4]USW_Client, runtime.heap_allocator())
	defer free(clients, runtime.heap_allocator())
	for &c, i in clients {
		c.protocol = async.Protocol(min(i, 2))
		c.port, c.roots, c.pool, c.path = port, roots, pool, "/ws"
	}
	// The fourth asks /ws-strict with an Origin over HTTP/1.1: refused.
	clients[3].protocol = .HTTP1
	clients[3].path, clients[3].origin = "/ws-strict", "https://elsewhere.invalid"
	for &c in clients {
		usw_start(&c, &r)
	}
	for &c in clients {
		usw_wait(t, &c)
	}
	for &c in clients[:3] {
		testing.expectf(t, c.error == nil, "%v: %v", c.protocol, c.error)
		testing.expectf(
			t,
			c.echo_n > 0 && string(c.echo[:c.echo_n]) == string(c.sent[:c.sent_n]),
			"%v echoed %q",
			c.protocol,
			string(c.echo[:c.echo_n]),
		)
		testing.expectf(t, c.closed && c.close.clean, "%v closed cleanly: %v", c.protocol, c.close)
	}
	refused := &clients[3]
	testing.expectf(t, refused.error == .Policy_Refused && refused.status == 403, "refused with 403: %v %d", refused.error, refused.status)

	us_stop(t, app)
	for p in async.Protocol {
		testing.expectf(t, us_count(&app.ws_closed, p) == 1, "%v: the server's session closed cleanly (%d)", p, us_count(&app.ws_closed, p))
	}
	testing.expect_value(t, intrinsics.atomic_load(&app.ws_refused), 1)
	for p in async.Protocol {
		head := string(app.ws_end_head[p][:app.ws_end_head_n[p]])
		testing.expectf(t, head == "/ws websocket", "%v: the closing call read the request's path and upgrade: %q", p, head)
	}
	// HTTP/1.1 reports the end of its session itself: clean, so not reset.
	testing.expect_value(t, us_count(&app.ws_resets, .HTTP1), 0)
	log.infof("websocket requests reset per protocol: %v", app.ws_resets)
	h3e_pool_destroy(t, pool)
	async.cert_pool_destroy(roots)
	us_end(t, app)
}

// A websocket session never ends by itself, so server_shutdown closes each
// open one with 1001 (going away, RFC 6455 section 7.4.1), over HTTP/1.1,
// HTTP/2 and HTTP/3 alike: with a zero deadline (wait however long the open
// requests take) each client sees the server's Close 1001, answers it, and
// the server retires; its handler sees each session end cleanly, not reset.
@(test)
server_shutdown_closes_open_websocket_sessions :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	config := async.Server_Config {
		tls       = us_tls(app),
		protocols = {.HTTP1, .HTTP2, .HTTP3},
		websocket = true,
	}
	if !us_start_shared(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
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
	clients := new([async.Protocol]USW_Client, runtime.heap_allocator())
	defer free(clients, runtime.heap_allocator())
	for &c, p in clients {
		c.protocol, c.port, c.roots, c.pool, c.path, c.hold = p, app.port, roots, pool, "/ws", true
		usw_start(&c, &r)
	}
	start := time.tick_now()
	open := false
	for !open && time.tick_since(start) < 15 * time.Second {
		open = true
		for &c in clients {
			open = open && intrinsics.atomic_load(&c.echoed)
		}
		time.sleep(time.Millisecond)
	}
	for &c in clients {
		testing.expectf(t, intrinsics.atomic_load(&c.echoed), "%v: the session is open: the echo came back", c.protocol)
	}
	if !open {
		for &c in clients {
			_ = async.cancel(&r, &c.task)
			usw_wait(t, &c)
		}
		us_stop(t, app)
		h3e_pool_destroy(t, pool)
		async.cert_pool_destroy(roots)
		us_end(t, app)
		return
	}

	// A hang guard (UC_GUARD): the HTTP/3 connection's second GOAWAY goes out
	// one PTO after the first, and a starved peer's RTT samples stretched the
	// PTO past 13 s with three sanitized suites at once.
	async.server_shutdown(&app.server, {})
	retired := sync.sema_wait_with_timeout(&app.done, UC_GUARD)
	testing.expect(t, retired, "the server retired after a shutdown with a zero deadline")
	if !retired {
		_ = async.cancel(&r, &app.task)
		_ = sync.sema_wait_with_timeout(&app.done, 10 * time.Second)
	}
	for &c in clients {
		usw_wait(t, &c)
	}
	for &c, p in clients {
		testing.expectf(t, c.closed && c.close.peer_code == 1001, "%v: the client saw the server's Close 1001: %v", p, c.close)
		testing.expectf(t, c.close.clean, "%v: the session closed cleanly: %v", p, c.close)
		testing.expectf(t, us_count(&app.ws_closed, p) == 1, "%v: the server's session closed cleanly (%d)", p, us_count(&app.ws_closed, p))
		testing.expectf(t, us_count(&app.ws_resets, p) == 0, "%v: the session's request was not reset (%d)", p, us_count(&app.ws_resets, p))
	}
	h3e_pool_destroy(t, pool)
	async.cert_pool_destroy(roots)
	us_end(t, app)
}

// Whether p lies in a block tracking holds.
us_tracked :: proc(tracking: ^mem.Tracking_Allocator, p: rawptr) -> bool {
	sync.mutex_lock(&tracking.mutex)
	defer sync.mutex_unlock(&tracking.mutex)
	for _, entry in tracking.allocation_map {
		if uintptr(entry.memory) <= uintptr(p) && uintptr(p) < uintptr(entry.memory) + uintptr(entry.size) {
			return true
		}
	}

	return false
}

// A server session's buffers and queued messages are the server's memory:
// one slot of its ws.session pool, reserved at startup, over HTTP/1.1,
// HTTP/2 and HTTP/3, with nothing from an allocator.
@(test)
server_websocket_sessions_take_a_slot_of_the_server :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	tracking: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracking, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&tracking)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	config := async.Server_Config {
		tls       = us_tls(app),
		protocols = {.HTTP1, .HTTP2, .HTTP3},
		websocket = true,
		allocator = mem.tracking_allocator(&tracking),
	}
	if !us_start_shared(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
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
	clients := new([async.Protocol]USW_Client, runtime.heap_allocator())
	defer free(clients, runtime.heap_allocator())
	for &c, p in clients {
		c.protocol, c.port, c.roots, c.pool, c.path, c.hold = p, app.port, roots, pool, "/ws", true
		usw_start(&c, &r)
	}
	start := time.tick_now()
	open := false
	for !open && time.tick_since(start) < 15 * time.Second {
		open = true
		for &c in clients {
			open = open && intrinsics.atomic_load(&c.echoed)
		}
		time.sleep(time.Millisecond)
	}
	for &c, p in clients {
		if !testing.expectf(t, intrinsics.atomic_load(&c.echoed), "%v: the session is open", p) {
			continue
		}
		session := intrinsics.atomic_load(&app.ws_session[p])
		if !testing.expectf(t, session != nil, "%v: the handler holds its session", p) {
			continue
		}
		// One slot of the server's ws.session pool holds them all.
		slot := uintptr(session._slot)
		testing.expectf(t, slot != 0, "%v: the session holds a slot", p)
		bytes := uintptr(session._layout.bytes)
		for part in ([3]rawptr{raw_data(session._in), raw_data(session._wire), raw_data(session._outputs)}) {
			at := uintptr(part)
			testing.expectf(t, at >= slot && at < slot + bytes, "%v: a buffer in the session's slot", p)
		}
		testing.expectf(t, !us_tracked(&tracking, raw_data(session._in)), "%v: nothing from the allocator", p)
	}
	sessions := async.server_memory(&app.server).pools[async.SERVER_POOL_WS_SESSION]
	testing.expect_value(t, sessions.name, "ws.session")
	testing.expect_value(t, sessions.used, len(async.Protocol))

	async.server_shutdown(&app.server, {})
	retired := sync.sema_wait_with_timeout(&app.done, UC_GUARD)
	testing.expect(t, retired, "the server retired after a shutdown with a zero deadline")
	if !retired {
		_ = async.cancel(&r, &app.task)
		_ = sync.sema_wait_with_timeout(&app.done, 10 * time.Second)
	}
	for &c in clients {
		usw_wait(t, &c)
	}
	h3e_pool_destroy(t, pool)
	async.cert_pool_destroy(roots)
	us_end(t, app)
	us_expect_no_leaks(t, &tracking)
}

// /big's body where curl gives up once the head announced it: anything over
// curl's --max-filesize.
UB_ABANDONED :: 1 << 20
// /big's body over a raw socket: more than loopback socket buffers hold, so a
// client that stops reading leaves the response in progress.
UB_BIG :: 4 << 20
// /huge's body, over the HTTP/1.1 request budget, which /big fits.
UB_HUGE :: 6 << 20
UB_REQUEST_BYTES :: 5 << 20

ub_fill :: proc(n: int) -> []u8 {
	body := make([]u8, n, runtime.heap_allocator())
	for &c, i in body {
		c = u8('a' + i % 26)
	}

	return body
}

// response_bytes over HTTP/1.1, HTTP/2 and HTTP/3 from a handler that keeps no
// state and returns .Done at once: status, header and body arrive, a HEAD gets
// the head with the body's length and no body, a second answer is refused
// with .Wrong_Phase, and a client that gives up on a large answer once its
// head arrived ends the request. The server's allocator holds nothing once it
// retired. The test fails, never skips, without a curl that speaks HTTP/3.
@(test)
server_response_bytes_answers_in_one_call :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 900 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	began := time.tick_now()
	tracking: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracking, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&tracking)

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	app.handler = ub_handler
	app.big = ub_fill(UB_ABANDONED)
	defer delete(app.big, runtime.heap_allocator())
	config := async.Server_Config {
		tls       = us_tls(app),
		protocols = {.HTTP1, .HTTP2, .HTTP3},
		allocator = mem.tracking_allocator(&tracking),
	}
	if !us_start(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	flags := [async.Protocol]string {
		.HTTP1 = "--http1.1",
		.HTTP2    = "--http2",
		.HTTP3    = "--http3-only",
	}
	for p in async.Protocol {
		port := app.quic_port if p == .HTTP3 else app.port
		base := fmt.tprintf("https://127.0.0.1:%d", port)
		get := [?]string{curl, flags[p], "-k", "-sS", "--max-time", "90", "--connect-timeout", "60", "-i", fmt.tprintf("%s/bytes", base)}
		code, output, ok := h3e_execute(get[:])
		testing.expectf(t, ok && code == 0, "%v GET: %d %s", p, code, output)
		lower := strings.to_lower(output, context.temp_allocator)
		body := fmt.tprintf("bytes %s GET", us_protocol_name(p))
		testing.expectf(t, strings.contains(lower, " 201"), "%v: 201: %q", p, output)
		testing.expectf(t, strings.contains(lower, "x-answer: one-call"), "%v: the header: %q", p, output)
		testing.expectf(t, strings.has_suffix(output, body), "%v: the body: %q", p, output)

		head := [?]string{curl, flags[p], "-k", "-sS", "--max-time", "90", "--connect-timeout", "60", "-I", fmt.tprintf("%s/bytes", base)}
		code, output, ok = h3e_execute(head[:])
		testing.expectf(t, ok && code == 0, "%v HEAD: %d %s", p, code, output)
		lower = strings.to_lower(output, context.temp_allocator)
		length := len(fmt.tprintf("bytes %s HEAD", us_protocol_name(p)))
		testing.expectf(t, strings.contains(lower, fmt.tprintf("content-length: %d", length)), "%v: HEAD has the length: %q", p, output)
		testing.expectf(t, !strings.contains(output, "bytes "), "%v: HEAD has no body: %q", p, output)

		// curl gives up once the head announces more than it accepts.
		big := [?]string {
			curl, flags[p], "-k", "-sS", "--max-time", "90", "--connect-timeout", "60", "--max-filesize", "1000",
			"-o", "/dev/null", fmt.tprintf("%s/big", base),
		}
		code, output, ok = h3e_execute(big[:])
		testing.expectf(t, ok && code == 63, "%v: curl gave up on /big (exit 63): %d %s", p, code, output)
	}
	us_stop(t, app)
	for p in async.Protocol {
		testing.expectf(t, us_count(&app.requests, p) == 3, "%v: three requests (%d)", p, us_count(&app.requests, p))
		testing.expectf(t, us_count(&app.bytes_failed, p) == 0, "%v: every answer taken (%d refused)", p, us_count(&app.bytes_failed, p))
		testing.expectf(t, us_count(&app.wrong_phase, p) == 2, "%v: both second answers refused (%d)", p, us_count(&app.wrong_phase, p))
	}
	us_expect_no_leaks(t, &tracking)
	us_end(t, app)
	log.infof("response_bytes over three protocols took %v", time.tick_since(began))
}

// HTTP/1.1 over a raw socket, under a request budget: an answer over the
// budget is refused with .Capacity and the abandoned request is answered 500;
// a client that resets in the middle of a large answer, and one that stops
// reading until a shutdown's deadline cancels its request, both end the
// request. The server's allocator holds nothing once it retired.
@(test)
server_response_bytes_ends_with_its_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	began := time.tick_now()
	tracking: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracking, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&tracking)
	scope, created := async.budget_create_root({bytes = 256 << 20, streams = 64, jobs = 64})
	testing.expect_value(t, created, async.Budget_Scope_Error.None)
	defer async.budget_release_scope(&scope)

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	app.handler = ub_handler
	app.big = ub_fill(UB_BIG)
	defer delete(app.big, runtime.heap_allocator())
	app.huge = ub_fill(UB_HUGE)
	defer delete(app.huge, runtime.heap_allocator())
	config := async.Server_Config {
		allocator         = mem.tracking_allocator(&tracking),
		scope             = scope,
		connection_limits = {bytes = 128 << 20, streams = 16, jobs = 16},
		// The client that stops reading is held by no stall window within
		// us_stop's hang guard: only the shutdown's deadline ends it.
		http1             = {request_limits = {bytes = UB_REQUEST_BYTES, streams = 4, jobs = 4}, write_timeout = 10 * time.Minute},
	}
	if !us_start(t, app, &r, config) {
		us_stop(t, app)
		end_runtime(t, &r)
		return
	}
	endpoint := net.Endpoint{net.IP4_Loopback, app.port}

	// Over the budget: .Capacity, then the 500 of an abandoned request.
	refused, dialed := e2e_dial_tcp(endpoint)
	assert(dialed == nil)
	request := "GET /huge HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
	_, sent := net.send_tcp(refused, transmute([]u8)request)
	testing.expect(t, sent == nil, "the request went out")
	answer: [dynamic]u8
	answer.allocator = runtime.heap_allocator()
	defer delete(answer)
	for {
		buffer: [4096]u8
		n, error := net.recv_tcp(refused, buffer[:])
		if error != nil || n == 0 {
			break
		}
		append(&answer, ..buffer[:n])
	}
	e2e_close_tcp(refused)
	testing.expectf(t, strings.has_prefix(string(answer[:]), "HTTP/1.1 500"), "answered 500: %q", string(answer[:min(len(answer), 80)]))
	testing.expect_value(t, us_count(&app.capacity, .HTTP1), 1)

	// A reset in the middle of the answer: the client reads a little and
	// closes with unread bytes, which resets the connection.
	reset, reset_dialed := e2e_dial_tcp(endpoint)
	assert(reset_dialed == nil)
	request = "GET /big HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
	_, sent = net.send_tcp(reset, transmute([]u8)request)
	testing.expect(t, sent == nil, "the request went out")
	first: [1024]u8
	n, received := net.recv_tcp(reset, first[:])
	testing.expectf(t, received == nil && strings.has_prefix(string(first[:n]), "HTTP/1.1 200"), "the answer began: %q", string(first[:n]))
	net.close(reset)

	// A client that stops reading: the shutdown's deadline cancels it.
	stuck, stuck_dialed := e2e_dial_tcp(endpoint)
	assert(stuck_dialed == nil)
	_, sent = net.send_tcp(stuck, transmute([]u8)request)
	testing.expect(t, sent == nil, "the request went out")
	n, received = net.recv_tcp(stuck, first[:])
	testing.expectf(t, received == nil && n > 0, "the answer began")
	us_stop(t, app, 200 * time.Millisecond)
	net.close(stuck)

	testing.expect_value(t, us_count(&app.requests, .HTTP1), 3)
	testing.expect_value(t, us_count(&app.bytes_failed, .HTTP1), 1)
	us_expect_no_leaks(t, &tracking)
	end_runtime(t, &r)
	log.infof("response_bytes endings over HTTP/1.1 took %v", time.tick_since(began))
}

// Connections each pass of the early-answer test opens, one after another.
US_EARLY_ROUNDS :: 20
// The long answer's body: more than loopback takes in at once from a server
// whose client does not read yet.
US_EARLY_PAGE :: 256 * 1024

// The early-answer tests' handler: /long answers 413 with US_EARLY_PAGE bytes,
// anything else 413 "too large", before a byte of the request body was read.
us_early_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	protocol := async.request_protocol(r)
	intrinsics.atomic_add(&app.requests[protocol], 1)
	error: async.Error
	if async.request_path(r) == "/long" {
		page := make([]u8, US_EARLY_PAGE, runtime.heap_allocator())
		defer delete(page, runtime.heap_allocator())
		for &b in page {
			b = 'e'
		}
		error = async.response_bytes(w, 413, page)
	} else {
		error = async.response_text(w, 413, "too large")
	}
	if error != nil {
		intrinsics.atomic_add(&app.bytes_failed[protocol], 1)
	}
	return .Done
}

// A 413 sent while the client still uploads (RFC 9112 section 9.6): the answer
// ends the connection with most of the body unread, and the client goes on
// sending before it reads. The server reads out what still comes before it
// closes, so every client reads the whole 413 and then the end: a socket closed
// with input unread is answered with a reset, which can cost the client the
// answer it had not read yet. /short answers "too large"; /long answers
// US_EARLY_PAGE bytes, part of which may still be unsent when the server
// closes.
@(test)
server_http1_early_answer_reaches_an_uploading_client :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	app.handler = us_early_handler
	if !us_start(t, app, &r, {}) {
		us_stop(t, app)
		end_runtime(t, &r)
		return
	}
	endpoint := net.Endpoint{net.IP4_Loopback, app.port}
	body: [16 * 1024]u8
	for &b in body {
		b = 'x'
	}
	long_page := strings.repeat("e", US_EARLY_PAGE, runtime.heap_allocator())
	defer delete(long_page, runtime.heap_allocator())

	for path in ([]string{"/short", "/long"}) {
		expected := long_page if path == "/long" else "too large"
		head_buffer: [128]u8
		head := fmt.bprintf(head_buffer[:], "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1048576\r\n\r\n", path)
		clean, reset, lost: int
		for round in 0 ..< US_EARLY_ROUNDS {
			client, dialed := e2e_dial_tcp(endpoint)
			if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
				break
			}
			_, sent := net.send_tcp(client, transmute([]u8)head)
			testing.expectf(t, sent == nil, "the head went out: %v", sent)
			_, sent = net.send_tcp(client, body[:])
			testing.expectf(t, sent == nil, "the first 16 KiB went out: %v", sent)
			// More of the body: the server may already have answered and
			// closed, and a send that fails ends it.
			for _ in 0 ..< 16 {
				if _, more := net.send_tcp(client, body[:]); more != nil {
					break
				}
			}
			answer: [dynamic]u8
			answer.allocator = runtime.heap_allocator()
			failure: net.TCP_Recv_Error
			for {
				buffer: [16384]u8
				n, error := net.recv_tcp(client, buffer[:])
				if error != nil {
					failure = error
					break
				}
				if n == 0 {
					break
				}
				append(&answer, ..buffer[:n])
			}
			e2e_close_tcp(client)
			text := string(answer[:])
			split := strings.index(text, "\r\n\r\n")
			whole := strings.has_prefix(text, "HTTP/1.1 413") && split >= 0 && text[split + 4:] == expected
			switch {
			case whole && failure == nil:
				clean += 1
			case whole:
				reset += 1
				log.infof("%s round %d: the 413, then %v", path, round, failure)
			case:
				lost += 1
				log.infof("%s round %d: %d bytes of the answer, then %v", path, round, len(answer), failure)
			}
			delete(answer)
		}
		log.infof("early 413 (%s) during an upload: %d clean, %d reset after the answer, %d lost", path, clean, reset, lost)
		testing.expectf(
			t,
			clean == US_EARLY_ROUNDS,
			"every client read the 413 (%s) and the end: %d clean, %d reset, %d lost",
			path,
			clean,
			reset,
			lost,
		)
	}

	us_stop(t, app)
	testing.expect_value(t, us_count(&app.requests, .HTTP1), 2 * US_EARLY_ROUNDS)
	testing.expect_value(t, us_count(&app.bytes_failed, .HTTP1), 0)
	end_runtime(t, &r)
}

// One client of an early answer over TLS, as early_tcp_round: the fork's
// blocking TLS client sends head and the body blocks, then reads until
// close_notify (the clean end), another failure or the end of the stream.
early_tls_round :: proc(
	endpoint: net.Endpoint,
	roots: ^tls.Cert_Pool,
	head: string,
	status: string,
	expected: string,
) -> (
	Early_Outcome,
	int,
	string,
) {
	allocator := runtime.heap_allocator()
	socket, dialed := e2e_dial_tcp(endpoint)
	if dialed != nil {
		return .Lost, 0, fmt.tprintf("dial: %v", dialed)
	}
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	_ = net.set_option(socket, .Send_Timeout, 10 * time.Second)
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = socket
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	config := tls.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
	}
	if error := tls.client(conn, net.tcp_connection(transport), config, allocator); error != nil {
		net.close(socket)
		return .Lost, 0, fmt.tprintf("client: %v", error)
	}
	defer tls.conn_close(conn)
	if error := tls.handshake_until(conn, time.time_add(time.now(), 10 * time.Second)); error != nil {
		return .Lost, 0, fmt.tprintf("handshake: %v", error)
	}
	if _, error := tls.write(conn, transmute([]u8)head); error != nil {
		return .Lost, 0, fmt.tprintf("head: %v", error)
	}
	body: [16 * 1024]u8
	for &b in body {
		b = 'x'
	}
	for _ in 0 ..< 17 {
		// The server may already have answered and closed.
		if _, more := tls.write(conn, body[:]); more != nil {
			break
		}
	}
	answer: [dynamic]u8
	answer.allocator = allocator
	defer delete(answer)
	failure: tls.Error
	for {
		buffer: [16384]u8
		n, error := tls.read(conn, buffer[:])
		append(&answer, ..buffer[:max(n, 0)])
		if error != nil {
			failure = error
			break
		}
		if n == 0 {
			break
		}
	}
	failed := failure != nil && failure != tls.Error(tls.Protocol_Error.Close_Notify)

	return early_outcome(string(answer[:]), status, expected, failed), len(answer), fmt.tprintf("%v", failure)
}

// The early answer of us_early_handler over TLS: the unified server's close
// sends close_notify, shuts its write side and reads out what the client still
// sends before it closes, so every client reads the whole 413. Closed with
// the upload unread, the socket would answer with a reset, which can cost
// the client the part of the answer it had not read yet.
@(test)
server_https1_early_answer_reaches_an_uploading_client :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	app.handler = us_early_handler
	if !us_start(t, app, &r, {tls = us_tls(app), protocols = {.HTTP1}}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	roots := new(tls.Cert_Pool, runtime.heap_allocator())
	defer free(roots, runtime.heap_allocator())
	if added, roots_error := tls.cert_pool_parse(roots, H3E_CERT, runtime.heap_allocator()); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(roots)
	endpoint := net.Endpoint{net.IP4_Loopback, app.port}
	long_page := strings.repeat("e", US_EARLY_PAGE, runtime.heap_allocator())
	defer delete(long_page, runtime.heap_allocator())

	for path in ([]string{"/short", "/long"}) {
		expected := long_page if path == "/long" else "too large"
		head := fmt.tprintf("POST %s HTTP/1.1\r\nHost: synthetic.invalid\r\nContent-Length: 1048576\r\n\r\n", path)
		counts: [Early_Outcome]int
		for round in 0 ..< US_EARLY_ROUNDS {
			outcome, got, failure := early_tls_round(endpoint, roots, head, "HTTP/1.1 413", expected)
			counts[outcome] += 1
			if outcome != .Clean {
				log.infof("%s over TLS round %d: %v, %d bytes, then %s", path, round, outcome, got, failure)
			}
		}
		log.infof("early 413 (%s) over TLS during an upload: %v", path, counts)
		testing.expectf(t, counts[.Lost] == 0, "every client read the 413 (%s) over TLS: %v", path, counts)
	}

	us_stop(t, app)
	testing.expect_value(t, us_count(&app.requests, .HTTP1), 2 * US_EARLY_ROUNDS)
	testing.expect_value(t, us_count(&app.bytes_failed, .HTTP1), 0)
	us_end(t, app)
}

// Answers with an exchange (one header whose value lives in the exchange's
// head storage), sends it, and cancels the exchange in the same call, as
// response_send's contract allows.
uz_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	q := cast(^US_Req)r.user
	protocol := async.request_protocol(r)
	if async.request_closed(r) {
		if q != nil {
			us_record_failure(app, r, protocol)
			if async.request_reset(r) {
				intrinsics.atomic_add(&app.resets[protocol], 1)
			}
			async.exchange_destroy(&q.x)
			free(q, runtime.heap_allocator())
			r.user = nil
		}
		return .Done
	}
	if q != nil {
		return .Waiting
	}
	q = new(US_Req, runtime.heap_allocator())
	q.app = app
	r.user = q
	q.answered = true
	intrinsics.atomic_add(&app.requests[protocol], 1)
	if async.response_exchange_init(w, &q.x) != nil {
		intrinsics.atomic_add(&app.send_failed[protocol], 1)
		return .Done
	}
	headers := []async.HTTP_Header{{"X-Note", "a value the exchange copies into its head storage"}}
	if async.exchange_respond(&q.x, {status = 200, headers = headers, content_length = 100}) != nil {
		intrinsics.atomic_add(&app.send_failed[protocol], 1)
		return .Done
	}
	if async.response_send(w, &q.x) != nil {
		intrinsics.atomic_add(&app.send_failed[protocol], 1)
	}
	if async.exchange_cancel(&q.x) {
		intrinsics.atomic_add(&app.cancelled[protocol], 1)
	}

	return .Waiting
}

// A handler that answers, then cancels its exchange in the same call: the
// client sees a failed exchange on every protocol (HTTP/2 and HTTP/3 a reset
// stream with no head) and the server one reset per protocol. Over HTTP/3 the
// listener used to keep the head's values borrowed from the exchange and the
// capsule read them after the cancel freed them (heap-use-after-free under
// the address sanitizer).
@(test)
server_handler_cancels_after_answering :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	site.app.handler = uz_handler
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
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/x", timeout = UC_GUARD},
		{client = 1, method = .GET, path = "/x", timeout = UC_GUARD},
		{client = 2, method = .GET, path = "/x", timeout = UC_GUARD},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	protocols := [?]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
	for &j in jobs {
		p := protocols[j.client]
		testing.expectf(t, j.error != nil, "%v: the cancelled response is not a success (status %d)", p, j.status)
		if p != .HTTP1 {
			testing.expectf(t, j.error == .Peer_Reset, "%v: the stream is reset: %v", p, j.error)
			testing.expectf(t, j.status == 0, "%v: no head reached the client: status %d", p, j.status)
		}
	}
	uc_free(&run)
	uc_site_stop(t, site)
	app := &site.app
	for p in protocols {
		testing.expectf(t, us_count(&app.requests, p) == 1, "%v: one request", p)
		testing.expectf(t, us_count(&app.send_failed, p) == 0, "%v: response_send took the answer", p)
		testing.expectf(t, us_count(&app.cancelled, p) == 1, "%v: exchange_cancel ended it", p)
		testing.expectf(t, us_count(&app.resets, p) == 1, "%v: the server saw one reset", p)
		testing.expectf(t, app.failure[p] == .Host_Cancelled, "%v: request_failure after the handler's cancel: %v", p, app.failure[p])
	}
}

// The heads uh_handler builds, each within the exchange's limits
// (http.MAX_HEADERS fields, http.MAX_HEADER_SIZE octets of field lines): 100
// short fields; one field whose line is 15000 octets; 60 fields of 150-octet
// values; one field whose line fills the 16384 octets; one field at the
// HTTP/3 block's bound, which every protocol sends (the section prefix 8,
// :status 16, content-length 21, date 39 and x-big 5 + 6905 + 6 make the
// 7000 octets h3_response_block_bound allows).
UH_PATHS :: [?]string{"/fields-100", "/bytes-15k", "/fields-60-large", "/bytes-16k", "/block-edge"}

uh_filled :: proc(n: int, allocator: runtime.Allocator) -> string {
	text := make([]u8, n, allocator)
	for &c in text {
		c = 'v'
	}
	return string(text)
}

uh_head :: proc(path: string, allocator: runtime.Allocator) -> []async.HTTP_Header {
	headers := make([dynamic]async.HTTP_Header, allocator)
	switch path {
	case "/fields-100":
		for i in 0 ..< 100 {
			append(&headers, async.HTTP_Header{fmt.aprintf("x-f-%02d", i, allocator = allocator), "v"})
		}
	case "/bytes-15k":
		append(&headers, async.HTTP_Header{"x-big", uh_filled(15000 - len("x-big") - 4, allocator)})
	case "/fields-60-large":
		for i in 0 ..< 60 {
			append(&headers, async.HTTP_Header{fmt.aprintf("x-l-%02d", i, allocator = allocator), uh_filled(150, allocator)})
		}
	case "/bytes-16k":
		append(&headers, async.HTTP_Header{"x-big", uh_filled(16384 - len("x-big") - 4, allocator)})
	case "/block-edge":
		append(&headers, async.HTTP_Header{"x-big", uh_filled(6905, allocator)})
	}
	return headers[:]
}

// Answers each UH_PATHS head with an exchange and records what response_send
// returned; a refused head is answered 500 "refused" with response_text.
uh_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	q := cast(^US_Req)r.user
	protocol := async.request_protocol(r)
	if async.request_closed(r) {
		if q != nil {
			async.exchange_destroy(&q.x)
			free(q, runtime.heap_allocator())
			r.user = nil
		}
		return .Done
	}
	if q != nil {
		return .Waiting
	}
	index := -1
	for path, i in UH_PATHS {
		if async.request_path(r) == path {
			index = i
		}
	}
	if index < 0 {
		async.response_text(w, 404, "no such head")
		return .Waiting
	}
	q = new(US_Req, runtime.heap_allocator())
	q.app = app
	r.user = q
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.dynamic_arena_destroy(&arena)
	headers := uh_head(async.request_path(r),mem.dynamic_arena_allocator(&arena))
	assert(async.response_exchange_init(w, &q.x) == nil)
	assert(async.exchange_respond(&q.x, {status = 200, headers = headers, content_length = 0}) == nil)
	error := async.response_send(w, &q.x)
	app.head_error[protocol][index] = error
	app.head_seen[protocol][index] = true
	if error != nil {
		async.exchange_destroy(&q.x)
		async.response_text(w, 500, "refused")
		return .Waiting
	}
	assert(async.exchange_finish(&q.x) == nil)
	return .Waiting
}

// response_send checks a head the exchange accepted against what its protocol
// can carry, at the call: each head either goes out (nil, status 200) or is
// refused with .Capacity before anything was sent (the handler answers 500
// instead); never a reset after a nil response_send, never .Invalid_Config for
// a valid head.
@(test)
server_response_send_refuses_an_oversized_head_at_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	site.app.handler = uh_handler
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
	jobs: [len(configs) * len(UH_PATHS)]UC_Job
	for client in 0 ..< len(configs) {
		for path, i in UH_PATHS {
			// One at a time per client: an HTTP/3 pool's lanes are fewer
			// than the heads.
			n := client * len(UH_PATHS) + i
			jobs[n] = {client = client, method = .GET, path = path, timeout = UC_GUARD, after = n if i > 0 else 0}
		}
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	uc_free(&run)
	uc_site_stop(t, site)
	app := &site.app
	protocols := [?]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
	for &j, n in jobs {
		p := protocols[j.client]
		i := n % len(UH_PATHS)
		sent := app.head_error[p][i]
		log.infof("%v %s: response_send %v, client status %d, %v", p, j.path, sent, j.status, j.error)
		testing.expectf(t, app.head_seen[p][i], "%v %s: the handler ran", p, j.path)
		if j.path == "/block-edge" {
			testing.expectf(t, sent == nil, "%v %s: a head at the bound is refused: %v", p, j.path, sent)
		}
		if sent == nil {
			testing.expectf(t, j.error == nil && j.status == 200, "%v %s: sent, but the client got status %d, %v", p, j.path, j.status, j.error)
		} else {
			testing.expectf(t, sent == .Capacity, "%v %s: refused with %v, not .Capacity", p, j.path, sent)
			testing.expectf(t, j.error == nil && j.status == 500, "%v %s: refused, but the client got status %d, %v", p, j.path, j.status, j.error)
		}
	}
}

// Answers with a head of about 2100 octets of field section, within the
// server's own limits, records what response_send returned in head_error
// (index 0), and request_failure on the closing call.
ul_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	q := cast(^US_Req)r.user
	protocol := async.request_protocol(r)
	if async.request_closed(r) {
		if q != nil {
			async.exchange_destroy(&q.x)
			free(q, runtime.heap_allocator())
			r.user = nil
		}
		us_record_failure(app, r, protocol)
		return .Done
	}
	if q != nil {
		return .Waiting
	}
	q = new(US_Req, runtime.heap_allocator())
	q.app = app
	r.user = q
	value := uh_filled(2000, runtime.heap_allocator())
	defer delete(value, runtime.heap_allocator())
	headers := []async.HTTP_Header{{"x-big", value}}
	assert(async.response_exchange_init(w, &q.x) == nil)
	assert(async.exchange_respond(&q.x, {status = 200, headers = headers, content_length = 0}) == nil)
	app.head_error[protocol][0] = async.response_send(w, &q.x)
	app.head_seen[protocol][0] = true
	if app.head_error[protocol][0] == nil {
		assert(async.exchange_finish(&q.x) == nil)
	}
	return .Waiting
}

// A client that advertises SETTINGS_MAX_HEADER_LIST_SIZE of 1024 octets and a
// response head of about 2100, within the server's own limits: response_send
// takes it, the server finds on its first try to send it that the peer's
// limit refuses it, and resets the stream at once. The client's exchange
// fails with the reset, not at its 10 s deadline, and the handler's request
// ends with .Capacity.
@(test)
server_resets_a_head_over_the_peers_list_size_at_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	site.app.handler = ul_handler
	if !uc_site_start(t, site, &r, {.HTTP2}) {
		uc_site_stop(t, site)
		return
	}
	port := site.app.port
	limits := async.H2_CLIENT_DEFAULT_LIMITS
	limits.header_list_bytes = 1024
	configs := [?]async.Client_Config{{dial = uc_dial(port, &site.roots), protocols = {.HTTP2}, http2 = {limits = limits}}}
	jobs := [?]UC_Job{{method = .GET, path = "/big-head", timeout = 10 * time.Second}}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	uc_free(&run)
	failed := us_wait_failure(t, &site.app, .HTTP2)
	uc_site_stop(t, site)
	app := &site.app
	j := &jobs[0]
	took := time.tick_diff(j.began, j.ended)
	log.infof("response_send %v; client %v, status %d, after %v; request_failure %v", app.head_error[.HTTP2][0], j.error, j.status, took, app.failure[.HTTP2])
	testing.expect(t, app.head_seen[.HTTP2][0], "the handler ran")
	testing.expect_value(t, app.head_error[.HTTP2][0], nil)
	testing.expectf(t, j.error != nil && j.status == 0, "the client got status %d, %v", j.status, j.error)
	// The reset's failure, not the deadline's: a head retried until the
	// stream's deadline fails .Deadline_Exceeded at 10 s.
	testing.expectf(t, j.error == .Peer_Reset, "the exchange failed with %v after %v", j.error, took)
	if failed {
		testing.expectf(t, app.failure[.HTTP2] == .Capacity, "the request ended with %v, not .Capacity", app.failure[.HTTP2])
	}
}

// Calls ws_accept with a config that has no on_message, records what it
// returned and answers a plain 200.
uw_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	if async.request_closed(r) {
		return .Done
	}
	session: async.WS_Session
	protocol := async.request_protocol(r)
	app.ws_config_error[protocol] = async.ws_accept(r, w, {}, &session, {})
	async.response_text(w, 200, "ok")
	return .Done
}

// ws_accept refuses a session config without on_message on every protocol:
// the unified server never calls the handler while a session runs, so a
// pull-mode session would take one message and stall for good.
@(test)
server_ws_accept_without_on_message_is_invalid_config :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	site.app.handler = uw_handler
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
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/x", timeout = UC_GUARD},
		{client = 1, method = .GET, path = "/x", timeout = UC_GUARD},
		{client = 2, method = .GET, path = "/x", timeout = UC_GUARD},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	protocols := [?]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
	for &j in jobs {
		p := protocols[j.client]
		testing.expectf(t, j.error == nil && j.status == 200, "%v: the plain answer arrives: %v, status %d", p, j.error, j.status)
	}
	uc_free(&run)
	uc_site_stop(t, site)
	for p in protocols {
		testing.expect_value(t, site.app.ws_config_error[p], async.Error(async.General_Error.Invalid_Config))
	}
}

// The mutual-TLS fixtures: a server certificate for localhost, a client
// certificate, and the root that issued both.
UP_ROOT :: #load("../../testdata/mtls/root.pem")
UP_SERVER_CERT :: #load("../../testdata/mtls/server.pem")
UP_SERVER_KEY :: #load("../../testdata/mtls/server-key.pem")
UP_CLIENT_CERT :: #load("../../testdata/mtls/client.pem")
UP_CLIENT_KEY :: #load("../../testdata/mtls/client-key.pem")

// Records request_peer_identity: /certified in slot 0, anything else in slot 1.
up_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	protocol := async.request_protocol(r)
	slot := 0 if async.request_path(r) == "/certified" else 1
	app.peers[protocol][slot] = async.request_peer_identity(r)
	intrinsics.atomic_add(&app.requests[protocol], 1)
	_ = async.response_text(w, 200, "ok")

	return .Done
}

// A server that asks for client certificates in tls.client_auth, which the
// HTTP/3 listener takes too: a client that presents one is named by
// request_peer_identity on each protocol (authenticated, with the SHA-256 of its
// certificate), and a client that presents none is served with the zero
// identity.
@(test)
server_request_peer_names_the_client_certificate :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	heap := runtime.heap_allocator()
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, heap)
	defer free(app, heap)
	app.handler = up_handler
	server_store, server_error := async.certificate_from_pem(UP_SERVER_CERT, UP_SERVER_KEY, heap)
	assert(server_error == nil)
	app.store = server_store
	client_store, client_error := async.certificate_from_pem(UP_CLIENT_CERT, UP_CLIENT_KEY, heap)
	assert(client_error == nil)
	expected, fingerprint_error := async.certificate_fingerprint(client_store)
	assert(fingerprint_error == nil)
	roots := new(async.Cert_Pool, heap)
	defer free(roots, heap)
	if added, roots_error := async.cert_pool_parse(roots, UP_ROOT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	auth := async.Client_Auth_Config {
		client_auth  = .Verify_Client_Cert_If_Given,
		client_cas = roots.roots[:roots.count],
	}
	pool := new(async.H3_Pool, heap)
	defer free(pool, heap)
	assert(async.h3_pool_init(pool, {}) == nil)
	config := async.Server_Config {
		tls       = async.Accept_TLS_Config{certificates = {app.store}, client_auth = &auth, handshake_timeout = UC_GUARD},
		protocols = {.HTTP1, .HTTP2, .HTTP3},
	}
	if us_start_shared(t, app, &r, config) {
		port := app.port
		certified := async.Dial_Config {
			host = "127.0.0.1",
			port = port,
			tls  = async.Dial_TLS{server_name = "localhost", root_cas = roots, certificates = {client_store}},
		}
		anonymous := certified
		anonymous.tls = async.Dial_TLS{server_name = "localhost", root_cas = roots}
		configs := [?]async.Client_Config {
			{dial = certified, protocols = {.HTTP1}},
			{dial = certified, protocols = {.HTTP2}},
			{dial = certified, protocols = {.HTTP3}, h3_pool = pool},
			{dial = anonymous, protocols = {.HTTP1}},
		}
		jobs := [?]UC_Job {
			{client = 0, method = .GET, path = "/certified", timeout = UC_GUARD},
			{client = 1, method = .GET, path = "/certified", timeout = UC_GUARD},
			{client = 2, method = .GET, path = "/certified", timeout = UC_GUARD},
			{client = 3, method = .GET, path = "/anonymous", timeout = UC_GUARD},
		}
		run := UC_Runner {
			port    = port,
			configs = configs[:],
			jobs    = jobs[:],
		}
		uc_run(t, &run, &r)
		for &j in jobs {
			testing.expectf(t, j.error == nil && j.status == 200, "%s over %v: %v status %d", j.path, configs[j.client].protocols, j.error, j.status)
		}
		uc_free(&run)
	}
	us_stop(t, app)
	for p in async.Protocol {
		testing.expectf(t, app.peers[p][0].authenticated, "%v: the client certificate authenticated", p)
		testing.expectf(t, app.peers[p][0].certificate_sha256 == expected, "%v: request_peer_identity names the client certificate", p)
	}
	testing.expect(t, app.peers[.HTTP1][1] == {}, "without a certificate request_peer_identity is the zero identity")
	h3e_pool_destroy(t, pool)
	async.cert_pool_destroy(roots)
	testing.expect(t, async.certificate_destroy(client_store) == nil, "client store destroyed")
	us_end(t, app)
}

// An absolute-form target over HTTP/1.1 reaches the handler as HTTP/2's and
// HTTP/3's :path would (RFC 9112 section 3.2.2): request_path is the path and
// query, request_authority the target's authority. A handler that routes on
// the path sees "/hello?x" on every protocol.
@(test)
server_request_path_of_an_absolute_form_target :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, {}) {
		us_stop(t, app)
		end_runtime(t, &r)
		return
	}
	client, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(dialed == nil)
	request := "GET http://127.0.0.1/hello?x HTTP/1.1\r\nHost: other.example\r\nConnection: close\r\n\r\n"
	_, sent := net.send_tcp(client, transmute([]u8)request)
	testing.expect(t, sent == nil, "the request went out")
	buffer: [1024]u8
	n := 0
	for n < len(buffer) {
		got, error := net.recv_tcp(client, buffer[n:])
		if error != nil || got == 0 {
			break
		}
		n += got
	}
	e2e_close_tcp(client)
	answer := string(buffer[:n])
	testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 200 "), "status line: %q", answer)
	testing.expectf(t, strings.has_suffix(answer, "\r\n\r\nHTTP1 GET /hello?x"), "body: %q", answer)
	us_stop(t, app)
	end_runtime(t, &r)
}

// Answers with its own exchange (a hundred body bytes promised, five
// submitted), then destroys the exchange, frees its state and returns .Done
// in the same call: the handler abandons the request it answered.
ua_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	if async.request_closed(r) {
		return .Done
	}
	protocol := async.request_protocol(r)
	intrinsics.atomic_add(&app.requests[protocol], 1)
	q := new(US_Req, runtime.heap_allocator())
	q.app = app
	defer free(q, runtime.heap_allocator())
	defer async.exchange_destroy(&q.x)
	if async.response_exchange_init(w, &q.x) != nil {
		intrinsics.atomic_add(&app.send_failed[protocol], 1)
		return .Done
	}
	if async.exchange_respond(&q.x, {status = 200, content_length = 100}) != nil {
		intrinsics.atomic_add(&app.send_failed[protocol], 1)
		return .Done
	}
	chunk, copied := async.owned_copy_bounded(transmute([]u8)string("part\n"), 5)
	assert(copied == nil)
	assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
	if async.response_send(w, &q.x) != nil {
		intrinsics.atomic_add(&app.send_failed[protocol], 1)
	}

	return .Done
}

// A handler that answers, then destroys its exchange and returns .Done in the
// same call: the request is abandoned (Handler's contract), the client never
// gets the hundred bytes it was promised, and the server finishes. Over
// HTTP/1.1 the connection used to keep pumping the exchange the handler had
// freed (heap-use-after-free under the address sanitizer).
@(test)
server_handler_abandons_after_answering :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	site.app.handler = ua_handler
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
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/x", timeout = UC_GUARD},
		{client = 1, method = .GET, path = "/x", timeout = UC_GUARD},
		{client = 2, method = .GET, path = "/x", timeout = UC_GUARD},
	}
	run := UC_Runner {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	uc_run(t, &run, &r)
	protocols := [?]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
	for &j in jobs {
		p := protocols[j.client]
		testing.expectf(t, j.error != nil, "%v: the abandoned response is not a success (status %d, %d bytes)", p, j.status, len(j.received))
	}
	uc_free(&run)
	uc_site_stop(t, site)
	app := &site.app
	for p in protocols {
		testing.expectf(t, us_count(&app.requests, p) == 1, "%v: one request", p)
		testing.expectf(t, us_count(&app.send_failed, p) == 0, "%v: response_send took the answer", p)
	}
}

// Never answers and returns .Waiting on every call, its closing call
// included, which it counts.
uk_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	protocol := async.request_protocol(r)
	if async.request_closed(r) {
		intrinsics.atomic_add(&app.closing[protocol], 1)
		return .Waiting
	}
	if r.user == nil {
		r.user = app
		intrinsics.atomic_add(&app.requests[protocol], 1)
	}

	return .Waiting
}

// A shutdown whose deadline cancels connections whose handler keeps returning
// .Waiting, its closing call included: that call is the last on every
// protocol, and the server finishes. Over HTTP/2 the connection's on_cancel
// used to yield until the handler returned .Done, which it never does, and
// the server never finished. The request records the server allocated are
// freed with their requests: over HTTP/2 and HTTP/3 they used to be freed
// only when the handler returned .Done.
@(test)
server_cancel_ends_a_handler_that_keeps_waiting :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	tracking: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracking, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&tracking)
	r: async.Runtime
	site := new(UC_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	site.app.handler = uk_handler
	us_runtime(&r)
	if added, roots_error := async.cert_pool_parse(&site.roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	assert(async.h3_pool_init(&site.pool, {}) == nil)
	config := async.Server_Config {
		tls       = us_tls(&site.app),
		protocols = {.HTTP1, .HTTP2, .HTTP3},
		allocator = mem.tracking_allocator(&tracking),
	}
	if !us_start_shared(t, &site.app, &r, config) {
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
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/x", timeout = 30 * time.Second},
		{client = 1, method = .GET, path = "/x", timeout = 30 * time.Second},
		{client = 2, method = .GET, path = "/x", timeout = 30 * time.Second},
	}
	run := new(UC_Runner, runtime.heap_allocator())
	defer free(run, runtime.heap_allocator())
	run^ = {
		port    = port,
		configs = configs[:],
		jobs    = jobs[:],
	}
	Client_Thread :: struct {
		t:   ^testing.T,
		run: ^UC_Runner,
		r:   ^async.Runtime,
	}
	ct := Client_Thread{t, run, &r}
	clients := thread.create_and_start_with_poly_data(&ct, proc(ct: ^Client_Thread) {
		uc_run(ct.t, ct.run, ct.r)
	}, context)
	app := &site.app
	protocols := [?]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
	// A hang guard: every request reached the handler.
	start := time.tick_now()
	for time.tick_since(start) < 30 * time.Second {
		arrived := 0
		for p in protocols {
			arrived += us_count(&app.requests, p)
		}
		if arrived == len(protocols) {
			break
		}
		time.sleep(time.Millisecond)
	}
	for p in protocols {
		testing.expectf(t, us_count(&app.requests, p) == 1, "%v: the request reached the handler", p)
	}
	us_stop(t, app, 200 * time.Millisecond)
	thread.join(clients)
	thread.destroy(clients)
	for &j in jobs {
		p := protocols[j.client]
		testing.expectf(t, j.error != nil, "%v: the cancelled request is not a success (status %d)", p, j.status)
	}
	uc_free(run)
	h3e_pool_destroy(t, &site.pool)
	us_end(t, app)
	async.cert_pool_destroy(&site.roots)
	for p in protocols {
		testing.expectf(t, us_count(&app.closing, p) == 1, "%v: one closing call, got %d", p, us_count(&app.closing, p))
	}
	records := 0
	for _, entry in tracking.allocation_map {
		log.infof("left allocated: %d bytes at %v", entry.size, entry.location)
		if entry.size == size_of(async.Server_Request) {
			records += 1
		}
	}
	testing.expectf(t, records == 0, "no request record left allocated (%d)", records)
}

// A session whose on_close destroys it (ws_session_destroy allows that) over
// each protocol: every client echoes and closes cleanly, and the handler's
// closing call sees the request closed, not reset. Over HTTP/1.1 the server
// used to read the end from the destroyed session, which answers "not
// ended", and reported the clean close as a reset with .Handle_Closed.
@(test)
server_websocket_destroyed_in_on_close_ends_cleanly :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	config := async.Server_Config {
		tls       = us_tls(app),
		protocols = {.HTTP1, .HTTP2, .HTTP3},
		websocket = true,
	}
	if !us_start_shared(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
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

	clients := new([3]USW_Client, runtime.heap_allocator())
	defer free(clients, runtime.heap_allocator())
	for &c, i in clients {
		c.protocol = async.Protocol(i)
		c.port, c.roots, c.pool, c.path = app.port, roots, pool, "/ws-destroy"
	}
	for &c in clients {
		usw_start(&c, &r)
	}
	for &c in clients {
		usw_wait(t, &c)
	}
	for &c in clients {
		testing.expectf(t, c.error == nil, "%v: %v", c.protocol, c.error)
		testing.expectf(
			t,
			c.echo_n > 0 && string(c.echo[:c.echo_n]) == string(c.sent[:c.sent_n]),
			"%v echoed %q",
			c.protocol,
			string(c.echo[:c.echo_n]),
		)
		testing.expectf(t, c.closed && c.close.clean, "%v closed cleanly: %v", c.protocol, c.close)
	}

	us_stop(t, app)
	for p in async.Protocol {
		testing.expectf(t, us_count(&app.requests, p) == 1, "%v: one request (%d)", p, us_count(&app.requests, p))
	}
	// HTTP/1.1 reports the end of its session itself: clean, so not reset.
	// HTTP/2 and HTTP/3 take it from the tunnel, which the client may reset
	// once it dropped its exchange after the clean close (see
	// server_accepts_websockets_over_each_protocol).
	testing.expect_value(t, us_count(&app.ws_resets, .HTTP1), 0)
	testing.expect_value(t, us_count(&app.resets, .HTTP1), 0)
	testing.expect_value(t, us_count(&app.closed, .HTTP1), 1)
	testing.expectf(t, app.failure[.HTTP1] == nil, "HTTP1: request_failure of a clean close: %v", app.failure[.HTTP1])
	log.infof("websocket requests reset per protocol: %v", app.ws_resets)
	h3e_pool_destroy(t, pool)
	async.cert_pool_destroy(roots)
	us_end(t, app)
}

// A session the handler keeps past its request, over each protocol (it
// never calls ws_session_destroy), is destroyed only after the server is
// gone: its connection's records, an HTTP/2 driver or an HTTP/3 listener,
// are released by then, and the late destroy must touch none of them (the
// address sanitizer reports a read of any), only the session's own storage.
@(test)
server_websocket_kept_past_the_server_is_destroyed_late :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	config := async.Server_Config {
		tls       = us_tls(app),
		protocols = {.HTTP1, .HTTP2, .HTTP3},
		websocket = true,
	}
	if !us_start_shared(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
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
	clients := new([3]USW_Client, runtime.heap_allocator())
	defer free(clients, runtime.heap_allocator())
	for &c, i in clients {
		c.protocol = async.Protocol(i)
		c.port, c.roots, c.pool, c.path = app.port, roots, pool, "/ws-keep"
	}
	for &c in clients {
		usw_start(&c, &r)
	}
	for &c in clients {
		usw_wait(t, &c)
		testing.expectf(t, c.error == nil, "%v: %v", c.protocol, c.error)
	}
	us_stop(t, app)
	for p in async.Protocol {
		q := intrinsics.atomic_load(&app.kept[p])
		if !testing.expectf(t, q != nil, "%v: no session kept", p) do continue
		testing.expectf(t, async.ws_session_valid(&q.session), "%v: the kept session is gone", p)
		// Orphaned as its request ended: finished, over no transport, and
		// referenced by no record.
		testing.expectf(t, q.session._phase == .Finished, "%v: the kept session is %v", p, q.session._phase)
		testing.expectf(t, q.session._transport == .None, "%v: the kept session is over %v", p, q.session._transport)
		testing.expectf(t, q.session._owner_ref == nil, "%v: a record still refers to the kept session", p)
		async.ws_session_destroy(&q.session)
		testing.expectf(t, !async.ws_session_valid(&q.session), "%v: the late destroy did nothing", p)
		async.exchange_destroy(&q.x)
		delete(q.body)
		free(q, runtime.heap_allocator())
	}
	h3e_pool_destroy(t, pool)
	async.cert_pool_destroy(roots)
	us_end(t, app)
}

// Counts the allocations of a TLS record buffer's size (with room for a
// counting allocator's header) on the heap.
US_Record_Counter :: struct {
	records: int,
}

us_record_counter :: proc(c: ^US_Record_Counter) -> mem.Allocator {
	return {
		procedure = proc(
			data: rawptr,
			mode: mem.Allocator_Mode,
			size, alignment: int,
			old: rawptr,
			old_size: int,
			loc := #caller_location,
		) -> ([]byte, mem.Allocator_Error) {
			c := cast(^US_Record_Counter)data
			extra := size - async.TLS_RECORD_BYTES
			if (mode == .Alloc || mode == .Alloc_Non_Zeroed) && extra >= 0 && extra <= 128 {
				sync.atomic_add(&c.records, 1)
			}
			heap := runtime.heap_allocator()
			return heap.procedure(heap.data, mode, size, alignment, old, old_size, loc)
		},
		data = c,
	}
}

// A host that sets its own TLS stream allocator gets the connections' record
// buffers from it, as from any allocation of theirs; the server's pool serves
// only the default and budget allocators.
@(test)
server_tls_record_buffers_come_from_the_hosts_allocator :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl)
	if !has_curl {
		return
	}
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	counter: US_Record_Counter
	options := us_tls(app)
	options.stream.allocator = us_record_counter(&counter)
	if !us_start(t, app, &r, {tls = options, protocols = {.HTTP1}}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	hello := [?]string {
		curl, "--http1.1", "-k", "-sS", "--max-time", "60", "-o", "/dev/null",
		fmt.tprintf("https://127.0.0.1:%d/hello", app.port),
	}
	code, output, ok := h3e_execute(hello[:])
	testing.expectf(t, ok && code == 0, "GET: %d %s", code, output)
	us_stop(t, app)
	testing.expect(t, sync.atomic_load(&counter.records) > 0, "the record buffers from the host's")
	us_end(t, app)
}

// A large response over TLS to a client that reads slowly: the kernel takes
// part of each batch of records the server sends, and the rest follows from
// where it stopped, no record sealed twice, so the client reads the body
// whole and in order, over HTTP/1.1 and HTTP/2.
@(test)
server_tls_batches_survive_partial_sends :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl)
	if !has_curl {
		return
	}
	work, made := os.make_directory_temp("", "async-server-batch-*", context.temp_allocator)
	if !testing.expect(t, made == nil, "work directory") {
		return
	}
	defer os.remove_all(work)

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	app.handler = ub_handler
	app.big = ub_fill(UB_BIG)
	defer delete(app.big, runtime.heap_allocator())
	if !us_start(t, app, &r, {tls = us_tls(app), protocols = {.HTTP1, .HTTP2}}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	for flag in ([]string{"--http1.1", "--http2"}) {
		path := strings.concatenate({work, "/big"}, context.temp_allocator)
		get := [?]string {
			curl, flag, "-k", "-sS", "--max-time", "90", "--limit-rate", "4M",
			"-o", path, fmt.tprintf("https://127.0.0.1:%d/big", app.port),
		}
		code, output, ok := h3e_execute(get[:])
		testing.expectf(t, ok && code == 0, "%s GET: %d %s", flag, code, output)
		body, read_error := os.read_entire_file_from_path(path, context.temp_allocator)
		testing.expectf(t, read_error == nil && len(body) == len(app.big), "%s: %d bytes", flag, len(body))
		testing.expectf(t, string(body) == string(app.big), "%s: the body in order", flag)
	}
	us_stop(t, app)
	us_end(t, app)
}
