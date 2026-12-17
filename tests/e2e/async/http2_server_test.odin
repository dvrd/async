package async_e2e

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
import http "shared:async/http"
import hpack "shared:async/http/hpack"
import http2 "shared:async/http/v2"
import owned "shared:async/owned"

H2E_BIG :: 1048576
H2E_UPLOAD :: 100000
H2E_CHUNK :: 16384
H2E_CONNS :: 8
H2E_REFUSED_BYTES :: 4321

H2E_Route :: enum {
	Unknown,
	Udp,
	Hello,
	Echo,
	Big,
	Endless,
	Drain,
	Direct,
	Step,
	Defer,
	Hold,
	Slow,
	Goaway,
	Refused,
	Timer,
	Nolimit,
	Four,
	Four_Free,
	Sixty_Four,
	Events,
	Poll,
	Authority,
	Trailers_Ok,
	Trailers_Empty,
	Trailers_Bad,
	Trailers_Cookie,
	Trailers_In,
	Short,
	Trailers_Big,
	Duplex,
}

H2E_Deadline :: enum {
	Keep,
	Clear,
	After,
}

H2E_Tunnel_Seen :: struct {
	calls:                int,
	readable_first:       int,
	writable_first:       int,
	writable_after_write: int,
	off_task:             int,
	echoed:               int,
	finished:             bool,
	read_error:           async.Error,
	failure:              async.Error,
	peer_code:            u32,
}

H2E_App :: struct {
	r:          ^async.Runtime,
	config:     async.H2_Server_Config,
	tls:        ^async.Accept_TLS_Config,
	records:    ^async.TLS_Record_Pool,
	send_buffer: int,
	listener:   net.TCP_Socket,
	port:       int,
	acceptor:   ^thread.Thread,
	stop:       bool,
	mu:         sync.Mutex,
	conns:      [H2E_CONNS]^H2E_Conn,
	conn_count: int,
	retired:    sync.Sema,
	final:      [H2E_CONNS]async.H2_Server_Stats,
	quiescent:  [H2E_CONNS]bool,
	failures:   [H2E_CONNS]async.Error,
	cancels:    [H2E_CONNS]int,
	reset_read: async.Error,
	deferred:   int,
	off_task:   int,
	head_at:      i64,
	closed_at:    i64,
	opened_at:    i64,
	hold_open:  bool,
	hold_reset: bool,
	hold_resets: int,
	hold_read:  async.Error,
	resets:     int,
	drain_open: bool,
	direct:     H2E_Tunnel_Seen,
	step:       H2E_Tunnel_Seen,
	slow_resumes: int,
	slow_pause:   time.Duration,
	goaway_drain: time.Duration,
	handled:    int,
	timer_set:   time.Tick,
	timer_fired: time.Tick,
	past_set:    time.Tick,
	past_fired:  time.Tick,
	timer_steps: int,
	body_error: async.Error,
	quiet:          time.Duration,
	deadline_mode:  H2E_Deadline,
	deadline:       time.Duration,
	deadline_error: async.Error,
	quiet_reset:    bool,
	quiet_read:     async.Error,
	quiet_worked:   bool,
	udp_protocol:   [32]u8,
	udp_protocol_n: int,
	udp_method:     [16]u8,
	udp_method_n:   int,
	authority:      [64]u8,
	authority_n:    int,
	authority_path:   [64]u8,
	authority_path_n: int,
	trailers_error:   async.Error,
	trailers_in:      [4]http.Header,
	trailers_in_n:    int,
	trailers_names:   [128]u8,
	trailers_body:    int,
}

H2E_Conn :: struct {
	task:        async.Task,
	index:       int,
	app:         ^H2E_App,
	socket:      async.Socket,
	stream:      async.Stream,
	server:      async.H2_Server,
	begun:       bool,
	handshaking: bool,
	serving:     bool,
	begin_error: async.Error,
	cancels:     int,
	records:     async.TLS_Record_Source,
}

H2E_Req :: struct {
	route:     H2E_Route,
	allocator: mem.Allocator,
	task:      ^async.Task,
	app:       ^H2E_App,
	x:         async.Exchange_Body,
	responded: bool,
	body:      [dynamic]u8,
	produced:  int,
	tunnel:    async.H2_Tunnel,
	accepted:  bool,
	worked:    bool,
	deferring: bool,
	finished:  bool,
	resumes_at: u64,
	out:       [128]u8,
	out_at:    int,
	out_len:   int,
}

h2e_route :: proc(path: string) -> H2E_Route {
	switch path {
	case "/hello", "/hello?1", "/hello?2", "/hello?3", "/hello?4", "/hello?5", "/hello?6":
		return .Hello
	case "/echo":
		return .Echo
	case "/nolimit":
		return .Nolimit
	case "/big":
		return .Big
	case "/endless":
		return .Endless
	case "/drain":
		return .Drain
	case "/udp":
		return .Udp
	case "/direct":
		return .Direct
	case "/step":
		return .Step
	case "/defer":
		return .Defer
	case "/hold":
		return .Hold
	case "/slow":
		return .Slow
	case "/goaway":
		return .Goaway
	case "/timer":
		return .Timer
	case "/refused":
		return .Refused
	case "/four":
		return .Four
	case "/four-free":
		return .Four_Free
	case "/sixty-four":
		return .Sixty_Four
	case "/events":
		return .Events
	case "/poll":
		return .Poll
	case "/authority", "//authority/../x":
		return .Authority
	case "/trailers-ok":
		return .Trailers_Ok
	case "/trailers-empty":
		return .Trailers_Empty
	case "/trailers-bad":
		return .Trailers_Bad
	case "/trailers-cookie":
		return .Trailers_Cookie
	case "/trailers-in":
		return .Trailers_In
	case "/short":
		return .Short
	case "/trailers-big":
		return .Trailers_Big
	case "/duplex":
		return .Duplex
	}

	return .Unknown
}

h2e_byte :: proc(i: int) -> u8 {
	return u8('a' + i % 23)
}

h2e_app_start :: proc(app: ^H2E_App, r: ^async.Runtime, config: async.H2_Server_Config) {
	app.r = r
	app.config = config
	app.direct = {readable_first = -1, writable_first = -1, writable_after_write = -1}
	app.step = {readable_first = -1, writable_first = -1, writable_after_write = -1}
	app.slow_resumes = -1
	app.listener, app.port = loopback_listener()
	assert(net.set_blocking(app.listener, false) == .None)
	app.acceptor = thread.create_and_start_with_poly_data(app, h2e_accept_loop)
}

h2e_accept_loop :: proc(app: ^H2E_App) {
	for !intrinsics.atomic_load(&app.stop) {
		socket, _, error := e2e_accept_tcp(app.listener)
		if error == .Would_Block || error == .Interrupted {
			time.sleep(2 * time.Millisecond)
			continue
		}
		if error != .None {
			continue
		}
		sync.lock(&app.mu)
		if app.conn_count == H2E_CONNS {
			sync.unlock(&app.mu)
			net.close(socket)
			continue
		}
		if app.send_buffer > 0 {
			_ = net.set_option(socket, .Send_Buffer_Size, app.send_buffer)
		}
		c := new(H2E_Conn, runtime.heap_allocator())
		c.index = app.conn_count
		app.conns[app.conn_count] = c
		app.conn_count += 1
		sync.unlock(&app.mu)
		c.app = app
		c.task = {
			data      = c,
			resume    = h2e_conn_resume,
			on_cancel = h2e_conn_cancel,
			on_done   = h2e_conn_done,
		}
		assert(async.register(app.r, &c.task) == nil)
		adopted: async.Runtime_Error
		c.socket, adopted = async.adopt(app.r, &c.task, socket)
		assert(adopted == nil)
		assert(async.wake(app.r, &c.task))
	}
}

h2e_conn_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^H2E_Conn)data
	if !c.begun {
		c.begun = true
		if c.app.tls != nil {
			records: async.TLS_Records
			if c.app.records != nil {
				records = async.tls_record_source_init(&c.records, c.app.records, c.app.tls.stream.allocator)
			}
			if error := async.accept_tls_begin_records(&c.stream, &c.task, c.socket, c.app.tls^, records);
			   error != nil {
				c.begin_error = error
				_ = async.close(c.socket)
				return .Done
			}
			c.handshaking = true
		} else if error := async.accept_tcp(&c.stream, &c.task, c.socket, {}); error != nil {
			c.begin_error = error
			_ = async.close(c.socket)
			return .Done
		}
	}
	if c.handshaking {
		if error := async.stream_drive(&c.stream); error != nil {
			c.begin_error = error
			return h2e_conn_abort(c)
		}
		error := async.accept_tls_finish(&c.stream)
		if error == .Pending {
			return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
		}
		if error != nil || c.stream.protocol != async.ALPN_H2 {
			c.begin_error = error if error != nil else async.General_Error.Invalid_Config
			return h2e_conn_abort(c)
		}
		c.handshaking = false
	}
	if !intrinsics.atomic_load(&c.serving) {
		if error := async.h2_server_begin(&c.server, &c.task, &c.stream, c.app.config, h2e_handler, c.app);
		   error != nil {
			c.begin_error = error
			async.stream_abort(&c.stream)
			return .Done
		}
		intrinsics.atomic_store(&c.serving, true)
	}

	return async.h2_server_resume(&c.server)
}

h2e_conn_abort :: proc(c: ^H2E_Conn) -> async.Resume_Result {
	async.stream_abort(&c.stream)
	_ = async.stream_drive(&c.stream)
	if async.stream_quiescent(&c.stream) {
		return .Done
	}

	return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
}

h2e_conn_cancel :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^H2E_Conn)data
	intrinsics.atomic_add(&c.cancels, 1)
	if !intrinsics.atomic_load(&c.serving) {
		if !c.begun {
			_ = async.close(c.socket)
			return .Done
		}
		return h2e_conn_abort(c)
	}

	return async.h2_server_cancel(&c.server)
}

h2e_conn_done :: proc(data: rawptr) {
	c := cast(^H2E_Conn)data
	c.app.final[c.index] = async.h2_server_stats(&c.server)
	c.app.failures[c.index] = async.h2_server_failure(&c.server)
	c.app.quiescent[c.index] = async.stream_quiescent(&c.stream)
	c.app.cancels[c.index] = intrinsics.atomic_load(&c.cancels)
	async.h2_server_destroy(&c.server)
	async.stream_destroy(&c.stream)
	sync.post(&c.app.retired)
}

h2e_first_server :: proc(app: ^H2E_App, timeout: time.Duration) -> ^async.H2_Server {
	start := time.tick_now()
	for time.tick_since(start) < timeout {
		sync.lock(&app.mu)
		c := app.conns[0]
		sync.unlock(&app.mu)
		if c != nil && intrinsics.atomic_load(&c.serving) {
			return &c.server
		}
		time.sleep(time.Millisecond)
	}

	return nil
}

h2e_app_stop :: proc(t: ^testing.T, app: ^H2E_App) {
	intrinsics.atomic_store(&app.stop, true)
	thread.join(app.acceptor)
	thread.destroy(app.acceptor)
	net.close(app.listener)

	sync.lock(&app.mu)
	count := app.conn_count
	sync.unlock(&app.mu)
	for i in 0 ..< count {
		c := app.conns[i]
		if intrinsics.atomic_load(&c.serving) {
			async.h2_server_shutdown(&c.server, async.deadline_after(app.r, time.Second))
		}
	}
	all := true
	for _ in 0 ..< count {
		if !sync.sema_wait_with_timeout(&app.retired, 10 * time.Second) {
			all = false
		}
	}
	testing.expectf(t, all, "every connection retired (%d)", count)
	if !all {
		for i in 0 ..< count {
			async.cancel(app.r, &app.conns[i].task)
		}
		for _ in 0 ..< count {
			_ = sync.sema_wait_with_timeout(&app.retired, 10 * time.Second)
		}
	}
	for i in 0 ..< count {
		c := app.conns[i]
		testing.expectf(t, c.begin_error == nil, "connection %d began: %v", i, c.begin_error)
		free(c, runtime.heap_allocator())
	}
}

h2e_runtime :: proc(r: ^async.Runtime) {
	assert(async.init(r, {workers = 2, task_capacity = 16, io_capacity = 32}) == nil)
	assert(async.start(r) == nil)
}

h2e_respond :: proc(server: ^async.H2_Server, request: ^async.H2_Request, q: ^H2E_Req, status: int, length: i64) -> bool {
	method := http.Method.HEAD if request.method == "HEAD" else http.Method.GET
	if async.exchange_init(&q.x, method, {max_response_body_bytes = max(length, 0)}, q.allocator) != nil {
		return false
	}
	headers := []http.Header{{"Content-Type", "application/octet-stream"}}
	if async.exchange_respond(&q.x, {status = async.HTTP_Status(status), headers = headers, content_length = length}) != nil {
		return false
	}
	if async.h2_respond(server, request.id, &q.x) != nil {
		return false
	}
	q.responded = true
	intrinsics.atomic_store(&q.app.head_at, async.deadline_after(q.app.r, 0).at)

	return true
}

h2e_submit :: proc(q: ^H2E_Req, total: int, source: []u8) -> bool {
	for q.produced < total {
		amount := min(H2E_CHUNK, total - q.produced)
		chunk, error := owned.allocate(amount, q.allocator)
		if error != nil {
			return false
		}
		if source != nil {
			copy(chunk.data, source[q.produced:q.produced + amount])
		} else {
			for &c, i in chunk.data {
				c = h2e_byte(q.produced + i)
			}
		}
		result := async.exchange_submit(&q.x, &chunk)
		if result != .Accepted {
			owned.destroy(&chunk)
			return false
		}
		q.produced += amount
	}
	if q.x.state == .Producing {
		_ = async.exchange_finish(&q.x)
	}

	return true
}

h2e_event :: proc(q: ^H2E_Req, text: string) -> bool {
	chunk, error := owned.allocate(len(text), q.allocator)
	if error != nil {
		return false
	}
	copy(chunk.data, text)
	if async.exchange_submit(&q.x, &chunk) != .Accepted {
		owned.destroy(&chunk)
		return false
	}
	return true
}

h2e_read_body :: proc(server: ^async.H2_Server, request: ^async.H2_Request, q: ^H2E_Req) -> bool {
	buffer: [4096]u8
	for {
		n, error := async.h2_request_read(server, request.id, buffer[:])
		if n > 0 {
			append(&q.body, ..buffer[:n])
			continue
		}
		if error != .Pending && error != .EOF && q.app.body_error == nil {
			q.app.body_error = error
		}

		return error == .EOF
	}
}

h2e_handler :: proc(server: ^async.H2_Server, request: ^async.H2_Request, user: rawptr) -> async.Resume_Result {
	app := cast(^H2E_App)user
	q := cast(^H2E_Req)request.user
	if q == nil {
		q = new(H2E_Req, request.allocator)
		q.allocator = request.allocator
		q.app = app
		q.route = h2e_route(request.path)
		q.body = make([dynamic]u8, request.allocator)
		q.task = &runtime.container_of(server, H2E_Conn, "server").task
		request.user = q
		intrinsics.atomic_add(&app.handled, 1)
		intrinsics.atomic_store(&app.opened_at, async.deadline_after(app.r, 0).at)
	}
	if request.closed {
		intrinsics.atomic_store(&app.closed_at, async.deadline_after(app.r, 0).at)
		if request.reset && q.route == .Endless {
			_, app.reset_read = async.h2_request_read(server, request.id, nil)
			intrinsics.atomic_add(&app.resets, 1)
		}
		if q.route == .Direct && q.accepted && app.direct.read_error == nil {
			buffer: [16]u8
			_, error := async.h2_tunnel_read(&q.tunnel, buffer[:])
			if error != nil && error != .Pending && error != .EOF {
				app.direct.read_error = error
				app.direct.failure = async.h2_tunnel_failure(&q.tunnel)
				app.direct.peer_code = async.h2_tunnel_peer_code(&q.tunnel)
			}
		}
		if q.route == .Hold {
			_, app.hold_read = async.h2_request_read(server, request.id, nil)
			intrinsics.atomic_store(&app.hold_reset, request.reset)
			if request.reset {
				intrinsics.atomic_add(&app.hold_resets, 1)
			}
		}
		if q.route == .Events || q.route == .Poll {
			_, app.quiet_read = async.h2_request_read(server, request.id, nil)
			app.quiet_reset = request.reset
		}
		async.exchange_destroy(&q.x)
		delete(q.body)
		free(q, q.allocator)
		request.user = nil
		return .Done
	}

	switch q.route {
	case .Unknown:
		if !q.responded && !h2e_respond(server, request, q, 404, 0) {
			return .Done
		}
		_ = h2e_submit(q, 0, nil)
	case .Udp:
		if !q.responded {
			app.udp_protocol_n = copy(app.udp_protocol[:], request.protocol)
			app.udp_method_n = copy(app.udp_method[:], request.method)
			if !h2e_respond(server, request, q, 501, 0) {
				return .Done
			}
		}
		_ = h2e_submit(q, 0, nil)
	case .Authority:
		if !q.responded {
			app.authority_n = copy(app.authority[:], request.authority)
			app.authority_path_n = copy(app.authority_path[:], request.path)
			if !h2e_respond(server, request, q, 204, 0) {
				return .Done
			}
		}
		_ = h2e_submit(q, 0, nil)
	case .Duplex:
		if !q.responded && !h2e_respond(server, request, q, 200, -1) {
			return .Done
		}
		buffer: [256]u8
		for q.x.state == .Producing {
			n, error := async.h2_request_read(server, request.id, buffer[:])
			if n > 0 {
				chunk, allocated := owned.allocate(n, q.allocator)
				if allocated != nil {
					return .Done
				}
				copy(chunk.data, buffer[:n])
				if async.exchange_submit(&q.x, &chunk) != .Accepted {
					owned.destroy(&chunk)
					return .Done
				}
				continue
			}
			if error == .EOF {
				_ = async.exchange_finish(&q.x)
			}
			break
		}
	case .Trailers_Big:
		if !q.responded {
			if !h2e_respond(server, request, q, 200, H2E_UPLOAD) {
				return .Done
			}
			app.trailers_error = async.h2_respond_trailers(server, request.id, []http.Header{{"x-checksum", "abc"}})
		}
		_ = h2e_submit(q, H2E_UPLOAD, nil)
	case .Short:
		if !q.responded && !h2e_respond(server, request, q, 200, 10) {
			return .Done
		}
		_ = h2e_submit(q, 4, transmute([]u8)string("four"))
	case .Trailers_In:
		if !q.responded {
			if !h2e_read_body(server, request, q) {
				return .Waiting
			}
			app.trailers_body = len(q.body)
			at := 0
			for header in request.trailers {
				if app.trailers_in_n == len(app.trailers_in) {
					break
				}
				name := at
				at += copy(app.trailers_names[at:], header.name)
				value := at
				at += copy(app.trailers_names[at:], header.value)
				app.trailers_in[app.trailers_in_n] = {string(app.trailers_names[name:value]), string(app.trailers_names[value:at])}
				app.trailers_in_n += 1
			}
			if !h2e_respond(server, request, q, 204, 0) {
				return .Done
			}
		}
		_ = h2e_submit(q, 0, nil)
	case .Trailers_Ok, .Trailers_Empty, .Trailers_Bad, .Trailers_Cookie:
		if !q.responded {
			if !h2e_respond(server, request, q, 200, 5) {
				return .Done
			}
			trailers: []http.Header
			#partial switch q.route {
			case .Trailers_Ok:
				trailers = []http.Header{{"x-checksum", "abc"}}
			case .Trailers_Bad:
				trailers = []http.Header{{"x-checksum", "a\rb"}}
			case .Trailers_Cookie:
				trailers = []http.Header{{"x-checksum", "abc"}, {"Set-Cookie", "a=1"}}
			}
			app.trailers_error = async.h2_respond_trailers(server, request.id, trailers)
		}
		_ = h2e_submit(q, 5, transmute([]u8)string("hello"))
	case .Hello:
		if !q.responded && !h2e_respond(server, request, q, 200, 6) {
			return .Done
		}
		_ = h2e_submit(q, 6, transmute([]u8)string("hello\n"))
	case .Goaway:
		if !q.responded {
			if !h2e_respond(server, request, q, 200, 6) {
				return .Done
			}
			drain := app.goaway_drain if app.goaway_drain > 0 else 2 * time.Second
			async.h2_server_shutdown(server, async.deadline_after(app.r, drain))
		}
		_ = h2e_submit(q, 6, transmute([]u8)string("hello\n"))
	case .Echo, .Drain, .Nolimit:
		if q.route == .Drain {
			intrinsics.atomic_store(&app.drain_open, true)
		}
		if q.route == .Nolimit {
			_ = async.h2_request_body_min_rate(server, request.id, -1)
		}
		if !q.responded {
			if !h2e_read_body(server, request, q) {
				return .Waiting
			}
			if !h2e_respond(server, request, q, 200, i64(len(q.body))) {
				return .Done
			}
		}
		_ = h2e_submit(q, len(q.body), q.body[:])
	case .Big:
		if !q.responded && !h2e_respond(server, request, q, 200, H2E_BIG) {
			return .Done
		}
		_ = h2e_submit(q, H2E_BIG, nil)
	case .Endless:
		if !q.responded && !h2e_respond(server, request, q, 200, -1) {
			return .Done
		}
		_ = h2e_submit(q, http.DEFAULT_MAX_BODY_SIZE, nil)
	case .Four, .Four_Free:
		if !q.responded {
			if q.route == .Four_Free {
				assert(async.h2_response_min_rate(server, request.id, -1) == nil)
			}
			if !h2e_respond(server, request, q, 200, H2O_FOUR) {
				return .Done
			}
		}
		_ = h2e_submit(q, H2O_FOUR, nil)
	case .Sixty_Four:
		if !q.responded && !h2e_respond(server, request, q, 200, H2O_SIXTY_FOUR) {
			return .Done
		}

		_ = h2e_submit(q, H2O_SIXTY_FOUR, nil)
	case .Defer:
		if !q.deferring {
			producer, error := async.h2_request_defer(server, request.id)
			if error != nil {
				return .Done
			}
			q.deferring = true
			job := new(H2E_Job, runtime.heap_allocator())
			job^ = {producer = producer, worked = &q.worked}
			e2e_detach(job, h2e_worker)
			return .Waiting
		}
		if !intrinsics.atomic_load(&q.worked) {
			return .Waiting
		}
		if !q.responded {
			if !async.is_current_task(q.task) {
				intrinsics.atomic_add(&app.off_task, 1)
			}
			if !h2e_respond(server, request, q, 200, 9) {
				return .Done
			}
			intrinsics.atomic_add(&app.deferred, 1)
		}
		_ = h2e_submit(q, 9, transmute([]u8)string("deferred\n"))
	case .Slow:
		if !q.deferring {
			producer, error := async.h2_request_defer(server, request.id)
			if error != nil {
				return .Done
			}
			q.deferring = true
			q.resumes_at = async.h2_server_stats(server).resumes
			job := new(H2E_Job, runtime.heap_allocator())
			job^ = {producer = producer, worked = &q.worked, pause = app.slow_pause if app.slow_pause > 0 else 200 * time.Millisecond}
			e2e_detach(job, h2e_worker)
			return .Waiting
		}
		if !intrinsics.atomic_load(&q.worked) {
			return .Waiting
		}
		if !q.responded {
			app.slow_resumes = int(async.h2_server_stats(server).resumes - q.resumes_at)
			if !h2e_respond(server, request, q, 200, 5) {
				return .Done
			}
		}
		_ = h2e_submit(q, 5, transmute([]u8)string("slow\n"))
	case .Hold:
		intrinsics.atomic_store(&app.hold_open, true)
	case .Events, .Poll:
		if !q.deferring {
			switch app.deadline_mode {
			case .Keep:
			case .Clear:
				app.deadline_error = async.h2_response_deadline(server, request.id, {})
			case .After:
				app.deadline_error = async.h2_response_deadline(server, request.id, async.deadline_after(app.r, app.deadline))
			}
			if q.route == .Events {
				if !h2e_respond(server, request, q, 200, -1) || !h2e_event(q, "data: 1\n\n") {
					return .Done
				}
			}
			producer, error := async.h2_request_defer(server, request.id)
			if error != nil {
				return .Done
			}
			q.deferring = true
			job := new(H2E_Job, runtime.heap_allocator())
			job^ = {producer = producer, worked = &app.quiet_worked, pause = app.quiet}
			e2e_detach(job, h2e_worker)
			return .Waiting
		}
		if !intrinsics.atomic_load(&app.quiet_worked) || q.finished {
			return .Waiting
		}
		if !q.responded && !h2e_respond(server, request, q, 200, -1) {
			return .Done
		}
		if !h2e_event(q, "data: 2\n\n") {
			return .Done
		}
		_ = async.exchange_finish(&q.x)
		q.finished = true
	case .Refused:
		if !q.responded && !h2e_respond(server, request, q, 200, H2E_REFUSED_BYTES) {
			return .Done
		}
		if q.produced == 0 {
			chunk, error := owned.allocate(H2E_REFUSED_BYTES, runtime.heap_allocator())
			if error != nil {
				return .Done
			}
			if async.exchange_submit(&q.x, &chunk) != .Accepted {
				owned.destroy(&chunk)
				return .Done
			}
			q.produced = H2E_REFUSED_BYTES
			_ = async.exchange_finish(&q.x)
		}
	case .Direct:
		if !q.accepted {
			error := async.h2_tunnel_accept(server, request.id, .OK, []http.Header{{"Sec-WebSocket-Protocol", "echo"}}, &q.tunnel)
			if error == .Pending {
				return .Yield
			}
			if error != nil {
				return .Done
			}
			q.accepted = true
		}
		h2e_tunnel_echo(q, &app.direct)
	case .Step:
		if !q.accepted {
			error := async.h2_tunnel_accept(server, request.id, .OK, nil, &q.tunnel)
			if error == .Pending {
				return .Yield
			}
			if error != nil {
				return .Done
			}
			q.accepted = true
			async.h2_tunnel_attach(&q.tunnel, h2e_step, q)
		}
	case .Timer:
		if !q.accepted {
			error := async.h2_tunnel_accept(server, request.id, .OK, nil, &q.tunnel)
			if error == .Pending {
				return .Yield
			}
			if error != nil {
				return .Done
			}
			q.accepted = true
			async.h2_tunnel_attach(&q.tunnel, h2e_timer_step, q)
		}
	}

	return .Waiting
}

h2e_timer_step :: proc(t: ^async.H2_Tunnel, user: rawptr) -> async.Resume_Result {
	q := cast(^H2E_Req)user
	app := q.app
	app.timer_steps += 1
	now := time.tick_now()
	switch {
	case app.timer_set == {}:
		app.timer_set = now
		async.h2_tunnel_wake_at(t, async.deadline_after(app.r, 200 * time.Millisecond))
	case app.timer_fired == {}:
		if time.tick_diff(app.timer_set, now) >= 200 * time.Millisecond {
			app.timer_fired = now
			app.past_set = time.tick_now()
			async.h2_tunnel_wake_at(t, async.deadline_after(app.r, 0))
		}
	case app.past_fired == {}:
		app.past_fired = now
		_ = async.h2_tunnel_finish(t)
	}

	return .Waiting
}

H2E_Job :: struct {
	producer: async.Deferred_Producer,
	worked:   ^bool,
	pause:    time.Duration,
}

h2e_worker :: proc(job: ^H2E_Job) {
	time.sleep(job.pause if job.pause > 0 else 50 * time.Millisecond)
	intrinsics.atomic_store(job.worked, true)
	_ = async.deferred_producer_complete(&job.producer)
	async.deferred_producer_release(&job.producer)
	free(job, runtime.heap_allocator())
}

h2e_tunnel_echo :: proc(q: ^H2E_Req, seen: ^H2E_Tunnel_Seen) {
	seen.calls += 1
	if !async.is_current_task(q.task) {
		seen.off_task += 1
	}
	for {
		if q.out_at < q.out_len {
			n, error := async.h2_tunnel_write(&q.tunnel, q.out[q.out_at:q.out_len])
			q.out_at += n
			if error != nil {
				return
			}
			if q.out_at < q.out_len {
				return
			}
			seen.echoed += q.out_len - 5
			q.out_at, q.out_len = 0, 0
			if seen.writable_after_write < 0 {
				seen.writable_after_write = async.h2_tunnel_writable(&q.tunnel)
			}
			continue
		}
		bytes, _ := async.h2_tunnel_readable(&q.tunnel)
		if bytes > 0 && seen.readable_first < 0 {
			seen.readable_first = bytes
			seen.writable_first = async.h2_tunnel_writable(&q.tunnel)
		}
		buffer: [64]u8
		n, error := async.h2_tunnel_read(&q.tunnel, buffer[:])
		if n > 0 {
			copy(q.out[:], "echo:")
			q.out_len = 5 + copy(q.out[5:], buffer[:n])
			continue
		}
		if error != nil && error != .Pending && error != .EOF && seen.read_error == nil {
			seen.read_error = error
			seen.failure = async.h2_tunnel_failure(&q.tunnel)
			seen.peer_code = async.h2_tunnel_peer_code(&q.tunnel)
		}
		if error == .EOF && !q.finished {
			if async.h2_tunnel_finish(&q.tunnel) == nil {
				q.finished = true
				seen.finished = true
			}
		}
		return
	}
}

h2e_step :: proc(t: ^async.H2_Tunnel, user: rawptr) -> async.Resume_Result {
	q := cast(^H2E_Req)user
	h2e_tunnel_echo(q, &q.app.step)

	return .Waiting
}

h2e_execute :: proc(command: []string) -> (exit: int, output: string, ok: bool) {
	state, stdout, stderr, err := os.process_exec({command = command}, context.temp_allocator)
	if err != nil || !state.exited {
		return -1, string(stderr), false
	}

	return state.exit_code, strings.concatenate({string(stdout), string(stderr)}, context.temp_allocator), true
}

@(test)
h2_server_serves_curl :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl)
	if !has_curl {
		return
	}
	work, made := os.make_directory_temp("", "async-h2-curl-*", context.temp_allocator)
	if !testing.expect(t, made == nil, "work directory") {
		return
	}
	defer os.remove_all(work)
	path :: proc(work, name: string) -> string {
		return strings.concatenate({work, "/", name}, context.temp_allocator)
	}
	upload := make([]u8, H2E_UPLOAD, context.temp_allocator)
	for &c, i in upload {
		c = u8((i * 7 + 3) % 251)
	}
	testing.expect(t, os.write_entire_file(path(work, "upload"), upload) == nil, "upload file")

	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	base := fmt.tprintf("http://127.0.0.1:%d", app.port)

	multiplexed := [?]string {
		curl, "-sS", "--http2-prior-knowledge", "--max-time", "20", "-Z", "--parallel-max", "6",
		"-w", "%{http_version} %{response_code} %{size_download}\n",
		"-o", "/dev/null", fmt.tprintf("%s/hello?1", base),
		"-o", "/dev/null", fmt.tprintf("%s/hello?2", base),
		"-o", "/dev/null", fmt.tprintf("%s/hello?3", base),
		"-o", "/dev/null", fmt.tprintf("%s/hello?4", base),
		"-o", "/dev/null", fmt.tprintf("%s/hello?5", base),
		"-o", "/dev/null", fmt.tprintf("%s/hello?6", base),
	}
	code, output, ok := h2e_execute(multiplexed[:])
	testing.expectf(t, ok && code == 0, "multiplexed curl: %d %s", code, output)
	testing.expectf(t, strings.count(output, "2 200 6\n") == 6, "six HTTP/2 200 responses of 6 bytes: %q", output)
	sync.lock(&app.mu)
	first := app.conn_count
	sync.unlock(&app.mu)
	testing.expectf(t, first == 1, "the six requests shared one connection (%d)", first)

	post := [?]string {
		curl, "-sS", "--http2-prior-knowledge", "--max-time", "20",
		"--data-binary", strings.concatenate({"@", path(work, "upload")}, context.temp_allocator),
		"-o", path(work, "echoed"), fmt.tprintf("%s/echo", base),
	}
	code, output, ok = h2e_execute(post[:])
	testing.expectf(t, ok && code == 0, "POST curl: %d %s", code, output)
	echoed, read_error := os.read_entire_file_from_path(path(work, "echoed"), context.temp_allocator)
	testing.expectf(t, read_error == nil && len(echoed) == H2E_UPLOAD, "echoed %d bytes", len(echoed))
	testing.expect(t, read_error == nil && string(echoed) == string(upload), "the POST body came back unchanged")

	big := [?]string {
		curl, "-sS", "--http2-prior-knowledge", "--max-time", "20",
		"-w", "%{http_version} %{response_code} %{size_download}",
		"-o", path(work, "big"), fmt.tprintf("%s/big", base),
	}
	code, output, ok = h2e_execute(big[:])
	testing.expectf(t, ok && code == 0, "big curl: %d %s", code, output)
	testing.expectf(t, output == fmt.tprintf("2 200 %d", H2E_BIG), "big response: %q", output)
	body, big_error := os.read_entire_file_from_path(path(work, "big"), context.temp_allocator)
	same := big_error == nil && len(body) == H2E_BIG
	for c, i in body {
		if !same {
			break
		}
		same = c == h2e_byte(i)
	}
	testing.expect(t, same, "the 1 MiB body arrived intact")

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expectf(t, app.final[0].streams_total == 6, "six streams on the first connection: %v", app.final[0])
}

H2E_Client_Stream :: struct {
	handle:     http2.Stream_Handle,
	status:     int,
	interims:   int,
	interim:    int,
	data:       [dynamic]u8,
	ended:      bool,
	reset:      bool,
	reset_code: http2.Error_Code,
	not_processed: bool,
	trailers:   int,
	data_end:   bool,
}

H2E_Client :: struct {
	delivered, counted: int,
	c:       http2.Connection,
	socket:  net.TCP_Socket,
	input:   [16384]u8,
	at:      int,
	have:    int,
	eof:     bool,
	failed:  bool,
	goaway:  bool,
	write_failed: bool,
	read_error:   net.Network_Error,
	goaways:     int,
	goaway_last: u32,
	goaway_first: u32,
	goaway_code: http2.Error_Code,
	streams: [8]H2E_Client_Stream,
	count:   int,
}

h2e_client_init :: proc(cl: ^H2E_Client, port: int, window := 0) {
	socket, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(error == nil)
	assert(net.set_blocking(socket, false) == .None)
	cl.socket = socket
	limits := http2.DEFAULT_LIMITS
	if window > 0 {
		limits.stream_receive_window_bytes, limits.stream_receive_window_max_bytes = window, window
	}
	limits.reserved_streams = 0
	limits.unproductive_frames = 0
	assert(http2.connection_init(&cl.c, {role = .Client, limits = limits}, {enable_push = false}, context.allocator) == nil)
	assert(http2.connection_sink(&cl.c, h2e_client_sink, cl) == nil)
}

h2e_client_destroy :: proc(cl: ^H2E_Client) {
	assert(http2.connection_destroy(&cl.c) == nil)
	e2e_close_tcp(cl.socket)
	for &st in cl.streams[:cl.count] {
		delete(st.data)
	}
}

h2e_client_find :: proc(cl: ^H2E_Client, handle: http2.Stream_Handle) -> ^H2E_Client_Stream {
	for &st in cl.streams[:cl.count] {
		if st.handle == handle {
			return &st
		}
	}

	return nil
}

h2e_client_events :: proc(cl: ^H2E_Client) -> bool {
	progress := cl.delivered != cl.counted
	cl.counted = cl.delivered
	return progress
}

h2e_client_sink :: proc(user: rawptr, event: ^http2.Event_Payload) {
	cl := cast(^H2E_Client)user
	cl.delivered += 1

	#partial switch value in event {
	case http2.Headers_Event:
		if st := h2e_client_find(cl, value.stream); st != nil {
			if value.kind == .Response && int(value.summary.status) < 200 {
				st.interims += 1
				st.interim = int(value.summary.status)
			} else if value.kind == .Response {
				st.status = int(value.summary.status)
			} else if value.kind == .Trailers {
				st.trailers += 1
			}
			st.ended = st.ended || value.end_stream
		}
	case http2.Data_Event:
		if st := h2e_client_find(cl, value.stream); st != nil {
			chunk: [16384]u8
			for {
				n, _ := http2.connection_read(&cl.c, value.stream, chunk[:])
				if n == 0 {
					break
				}
				append(&st.data, ..chunk[:n])
			}
			st.data_end = st.data_end || value.end_stream
			st.ended = st.ended || value.end_stream
		} else {
			_ = http2.connection_read_drop(&cl.c, value.stream)
		}
	case http2.Stream_End_Event:
		if st := h2e_client_find(cl, value.stream); st != nil {
			st.ended = true
		}
	case http2.Reset_Event:
		if st := h2e_client_find(cl, value.stream); st != nil {
			st.reset, st.reset_code = true, value.code
		}
	case http2.Goaway_Event:
		cl.goaway = true
		cl.goaways += 1
		cl.goaway_last, cl.goaway_code = value.last_stream_id, value.code
		if cl.goaways == 1 {
			cl.goaway_first = value.last_stream_id
		}
	case http2.Not_Processed_Event:
		if st := h2e_client_find(cl, value.stream); st != nil {
			st.not_processed = true
		}
	case http2.Terminal_Event:
		cl.failed = true
	}
}

h2e_client_pump :: proc(cl: ^H2E_Client) {
	progress := false
	for !cl.write_failed {
		view, ok := http2.connection_output_front(&cl.c)
		if !ok {
			break
		}
		n, error := net.send_tcp(cl.socket, view.bytes)
		if error != .None {
			_ = http2.connection_output_advance(&cl.c, view.token, max(n, 0))
			if error != .Would_Block {
				cl.write_failed = true
			}
			break
		}
		_ = http2.connection_output_advance(&cl.c, view.token, n)
		progress = true
	}
	if cl.at == cl.have && !cl.eof {
		n, error := net.recv_tcp(cl.socket, cl.input[:])
		if error == .None {
			if n == 0 {
				cl.eof = true
			} else {
				cl.at, cl.have = 0, n
				progress = true
			}
		} else if error != .Would_Block && error != .Interrupted {
			cl.eof, cl.read_error = true, error
		}
	}
	fed := http2.connection_feed(&cl.c, cl.input[cl.at:cl.have], 0)
	cl.at += fed.consumed
	if cl.at == cl.have {
		cl.at, cl.have = 0, 0
	}
	progress = progress || fed.consumed > 0 || fed.work_used > 0
	progress = h2e_client_events(cl) || progress
	flushed := http2.connection_flush(&cl.c, 0)
	life := http2.connection_lifecycle(&cl.c, 32)
	progress = progress || flushed.work_used > 0 || life.work_used > 0
	progress = h2e_client_events(cl) || progress
	if !progress {
		time.sleep(time.Millisecond)
	}
}

h2e_client_open :: proc(
	cl: ^H2E_Client,
	method, path: string,
	end_stream: bool,
	protocol := "",
	content_length := "",
	extra: []hpack.Field = nil,
) -> ^H2E_Client_Stream {
	fields: [8]hpack.Field
	fields[0] = {":method", method, false}
	fields[1] = {":scheme", "http", false}
	fields[2] = {":authority", "localhost", false}
	fields[3] = {":path", path, false}
	count := 4
	if protocol != "" {
		fields[count] = {":protocol", protocol, false}
		count += 1
	}
	if content_length != "" {
		fields[count] = {"content-length", content_length, false}
		count += 1
	}
	for field in extra {
		fields[count] = field
		count += 1
	}
	for _ in 0 ..< 1000 {
		handle, error := http2.connection_open(&cl.c, fields[:count], end_stream)
		if error == http2.HTTP2_Error.Limit_Exceeded {
			h2e_client_pump(cl)
			continue
		}
		if error != nil {
			return nil
		}
		st := &cl.streams[cl.count]
		cl.count += 1
		st^ = {handle = handle}
		return st
	}

	return nil
}

h2e_client_send :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream, data: string, end_stream: bool) -> bool {
	for _ in 0 ..< 1000 {
		chunk, _ := owned.copy_bounded(transmute([]u8)data, len(data), context.allocator)
		error := http2.connection_send_data(&cl.c, st.handle, &chunk, end_stream)
		if error == nil {
			return true
		}
		owned.destroy(&chunk)
		if error != http2.HTTP2_Error.Limit_Exceeded {
			return false
		}
		h2e_client_pump(cl)
	}

	return false
}

h2e_client_until :: proc(
	cl: ^H2E_Client,
	st: ^H2E_Client_Stream,
	cond: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool,
	timeout := 10 * time.Second,
) -> bool {
	start := time.tick_now()
	for !cond(cl, st) {
		if cl.failed {
			h2e_client_pump(cl)
			return cond(cl, st)
		}
		if time.tick_since(start) > timeout {
			return false
		}
		h2e_client_pump(cl)
	}

	return true
}

h2e_ended :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
	return st.ended || st.reset
}

h2e_headed :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
	return st.status != 0 || st.reset
}

@(test)
h2_server_peer_reset_mid_response :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	endless := h2e_client_open(&cl, "GET", "/endless", true)
	testing.expect(t, endless != nil, "opened /endless")
	if endless != nil {
		some :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
			return len(st.data) >= 64 * 1024 || h2e_ended(cl, st)
		}
		testing.expect(t, h2e_client_until(&cl, endless, some), "64 KiB of the endless response arrived")
		testing.expect_value(t, endless.status, 200)
		testing.expect(t, !endless.ended, "the response is still going")
		testing.expect(t, http2.connection_reset(&cl.c, endless.handle, .Cancel) == nil, "client reset")

		start := time.tick_now()
		for intrinsics.atomic_load(&app.resets) == 0 && time.tick_since(start) < 10 * time.Second {
			h2e_client_pump(&cl)
		}
		testing.expect_value(t, intrinsics.atomic_load(&app.resets), 1)
		testing.expect_value(t, app.reset_read, .Peer_Reset)
	}

	hello := h2e_client_open(&cl, "GET", "/hello", true)
	testing.expect(t, hello != nil && h2e_client_until(&cl, hello, h2e_ended), "a later request completes")
	if hello != nil {
		testing.expect_value(t, hello.status, 200)
		testing.expect_value(t, string(hello.data[:]), "hello\n")
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_goaway_drains_open_requests :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	drain := h2e_client_open(&cl, "POST", "/drain", false)
	testing.expect(t, drain != nil, "opened /drain")
	start := time.tick_now()
	for !intrinsics.atomic_load(&app.drain_open) && time.tick_since(start) < 10 * time.Second {
		h2e_client_pump(&cl)
	}
	server := h2e_first_server(&app, time.Second)
	if !testing.expect(t, server != nil && drain != nil, "the request reached its handler") {
		h2e_client_destroy(&cl)
		h2e_app_stop(t, &app)
		end_runtime(t, &r)
		return
	}
	async.h2_server_shutdown(server, async.deadline_after(&r, 10 * time.Second))
	goaway :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
		return cl.goaway
	}
	testing.expect(t, h2e_client_until(&cl, drain, goaway), "GOAWAY arrived")

	testing.expect(t, h2e_client_send(&cl, drain, "drained", true), "body sent after GOAWAY")
	testing.expect(t, h2e_client_until(&cl, drain, h2e_ended), "the open request completed")
	testing.expect_value(t, drain.status, 200)
	testing.expect(t, !drain.reset, "not reset")
	testing.expect_value(t, string(drain.data[:]), "drained")

	closed :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
		return cl.eof
	}
	testing.expect(t, h2e_client_until(&cl, drain, closed), "the server closed the connection")

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_close_reads_out_the_peer :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	st := h2e_client_open(&cl, "GET", "/goaway", true)
	testing.expect(t, st != nil && h2e_client_until(&cl, st, h2e_ended), "the response completed")
	closed :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
		return cl.eof
	}
	testing.expect(t, st != nil && h2e_client_until(&cl, st, closed), "the server ended the connection")
	testing.expectf(t, cl.read_error == nil, "the server reset the connection: %v", cl.read_error)
	if st != nil {
		testing.expect_value(t, st.status, 200)
		testing.expect(t, !st.reset, "not reset")
		testing.expect_value(t, string(st.data[:]), "hello\n")
	}

	ping := [17]u8{0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}
	start := time.tick_now()
	reset: net.Network_Error
	for reset == nil && time.tick_since(start) < 200 * time.Millisecond {
		sent, send_error := net.send_tcp(cl.socket, ping[:])
		if send_error != nil {
			reset = send_error
			break
		}
		testing.expect_value(t, sent, len(ping))
		time.sleep(10 * time.Millisecond)
		scratch: [64]u8
		n, error := net.recv_tcp(cl.socket, scratch[:])
		if error != nil && error != .Would_Block && error != .Interrupted {
			reset = error
		}
		testing.expect_value(t, n, 0)
	}
	testing.expectf(t, reset == nil, "the server reset the connection: %v", reset)

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_shutdown_sends_two_goaways :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	drain := h2e_client_open(&cl, "POST", "/drain", false)
	testing.expect(t, drain != nil, "opened /drain")
	start := time.tick_now()
	for !intrinsics.atomic_load(&app.drain_open) && time.tick_since(start) < 10 * time.Second {
		h2e_client_pump(&cl)
	}
	server := h2e_first_server(&app, time.Second)
	if !testing.expect(t, server != nil && drain != nil, "the request reached its handler") {
		h2e_client_destroy(&cl)
		h2e_app_stop(t, &app)
		end_runtime(t, &r)
		return
	}
	queued := e2e_tcp_queued(cl.socket)
	async.h2_server_shutdown(server, async.deadline_after(&r, 10 * time.Second))
	GOAWAY_AND_PING :: 2 * (9 + 8)
	waited := time.tick_now()
	for e2e_tcp_queued(cl.socket) < queued + GOAWAY_AND_PING && time.tick_since(waited) < 30 * time.Second {
		time.sleep(time.Millisecond)
	}
	testing.expect(t, e2e_tcp_queued(cl.socket) >= queued + GOAWAY_AND_PING, "the first GOAWAY and its PING reached the client's socket")
	late := h2e_client_open(&cl, "GET", "/hello", true)
	testing.expect(t, late != nil, "opened a stream after the server's GOAWAY")
	_ = http2.connection_flush(&cl.c, 0)
	for {
		view, ok := http2.connection_output_front(&cl.c)
		if !ok {
			break
		}
		n, error := net.send_tcp(cl.socket, view.bytes)
		_ = http2.connection_output_advance(&cl.c, view.token, max(n, 0))
		if error != .None {
			break
		}
	}
	answered :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
		return cl.goaways >= 2 && (st == nil || st.not_processed || h2e_ended(cl, st))
	}
	testing.expect(t, h2e_client_until(&cl, late, answered), "both GOAWAY frames arrived")
	if late != nil {
		testing.expect(t, !late.not_processed, "the stream opened in the round trip was served")
		testing.expect_value(t, late.status, 200)
		testing.expect_value(t, cl.goaway_last, late.handle.stream_id)
	}
	testing.expect_value(t, cl.goaway_first, u32(0x7fffffff))
	testing.expect_value(t, cl.goaway_code, http2.Error_Code.No_Error)

	testing.expect(t, h2e_client_send(&cl, drain, "drained", true), "body sent after GOAWAY")
	testing.expect(t, h2e_client_until(&cl, drain, h2e_ended), "the open request completed")
	testing.expect_value(t, drain.status, 200)
	testing.expect(t, !drain.reset, "not reset")
	testing.expect_value(t, string(drain.data[:]), "drained")

	closed :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
		return cl.eof
	}
	testing.expect(t, h2e_client_until(&cl, drain, closed), "the server closed the connection")
	testing.expect_value(t, cl.goaways, 2)
	testing.expect_value(t, intrinsics.atomic_load(&app.handled), 2)

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

H2E_Raw :: struct {
	socket: net.TCP_Socket,
	input:  [65536]u8,
	have:   int,
}

H2E_Raw_Frame :: struct {
	kind:    u8,
	flags:   u8,
	stream:  u32,
	payload: []u8,
}

h2e_raw_frame :: proc(p: ^H2E_Raw) -> (frame: H2E_Raw_Frame, ok: bool) {
	for {
		if p.have >= 9 {
			length := int(p.input[0]) << 16 | int(p.input[1]) << 8 | int(p.input[2])
			if p.have >= 9 + length {
				frame.kind, frame.flags = p.input[3], p.input[4]
				frame.stream = (u32(p.input[5]) & 0x7f) << 24 | u32(p.input[6]) << 16 | u32(p.input[7]) << 8 | u32(p.input[8])
				frame.payload = make([]u8, length, context.temp_allocator)
				copy(frame.payload, p.input[9:9 + length])
				copy(p.input[:], p.input[9 + length:p.have])
				p.have -= 9 + length
				return frame, true
			}
		}
		if p.have == len(p.input) {
			return {}, false
		}
		n, error := net.recv_tcp(p.socket, p.input[p.have:])
		if error != nil || n <= 0 {
			return {}, false
		}
		p.have += n
	}
}

h2e_raw_u32 :: proc(b: []u8) -> u32 {
	return u32(b[0]) << 24 | u32(b[1]) << 16 | u32(b[2]) << 8 | u32(b[3])
}

@(test)
h2_server_answers_a_peer_goaway_with_one_goaway :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {idle_timeout = time.Minute, response_timeout = time.Minute})

	p := new(H2E_Raw, runtime.heap_allocator())
	defer free(p, runtime.heap_allocator())
	socket, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(dialed == nil)
	p.socket = socket
	_ = net.set_option(socket, .Receive_Timeout, 45 * time.Second)
	hello := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00" +
		"\x00\x00\x15\x01\x05\x00\x00\x00\x01" +
		"\x82\x86\x04\x06/hello\x01\x09localhost"
	sent, send_error := net.send_tcp(socket, transmute([]u8)hello)
	testing.expect(t, send_error == .None && sent == len(hello), "preface, SETTINGS and the request sent")

	settings_ack := "\x00\x00\x00\x04\x01\x00\x00\x00\x00"
	answered := false
	for !answered {
		frame, ok := h2e_raw_frame(p)
		if !ok {
			break
		}
		switch {
		case frame.kind == 4 && frame.flags & 1 == 0:
			_, _ = net.send_tcp(socket, transmute([]u8)settings_ack)
		case frame.stream == 1 && (frame.kind == 0 || frame.kind == 1) && frame.flags & 1 != 0:
			answered = true
		}
	}
	testing.expect(t, answered, "the request was answered")

	goaway := "\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
	_, _ = net.send_tcp(socket, transmute([]u8)goaway)
	start := time.tick_now()
	goaways, pings, early_pings: int
	last, code: u32 = max(u32), max(u32)
	for {
		frame, ok := h2e_raw_frame(p)
		if !ok {
			break
		}
		switch frame.kind {
		case 7:
			goaways += 1
			last, code = h2e_raw_u32(frame.payload[0:4]) & 0x7fffffff, h2e_raw_u32(frame.payload[4:8])
		case 6:
			if frame.flags & 1 == 0 {
				if goaways > 0 {
					pings += 1
				} else {
					early_pings += 1
				}
			}
		case 4:
			if frame.flags & 1 == 0 {
				_, _ = net.send_tcp(socket, transmute([]u8)settings_ack)
			}
		}
	}
	closed := time.tick_since(start)
	e2e_close_tcp(socket)
	log.infof("the server closed %v after the peer's GOAWAY (PINGs before its GOAWAY: %d)", closed, early_pings)
	testing.expect_value(t, goaways, 1)
	testing.expect_value(t, last, u32(1))
	testing.expect_value(t, code, u32(0))
	testing.expect_value(t, pings, 0)
	testing.expectf(t, closed < 30 * time.Second, "the server closed %v after the peer's GOAWAY", closed)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

h2e_raw_unread_case :: proc(t: ^testing.T, first: []u8) -> (goaway_code: u32, read_error: net.Network_Error) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})

	p := new(H2E_Raw, runtime.heap_allocator())
	defer free(p, runtime.heap_allocator())
	socket, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(dialed == nil)
	p.socket = socket
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	hello := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"
	sent, send_error := net.send_tcp(socket, transmute([]u8)hello)
	testing.expect(t, send_error == .None && sent == len(hello), "preface and SETTINGS sent")
	settings, got := h2e_raw_frame(p)
	testing.expect(t, got && settings.kind == 4, "the server's SETTINGS arrived")

	input := make([dynamic]u8, context.temp_allocator)
	append(&input, ..first)
	for len(input) < 64 << 10 {
		append(&input, ..[]u8{0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8})
	}
	sent, send_error = net.send_tcp(socket, input[:])
	testing.expectf(t, send_error == .None && sent == len(input), "the input sent: %d, %v", sent, send_error)
	retired := sync.sema_wait_with_timeout(&app.retired, 30 * time.Second)
	testing.expect(t, retired, "the server ended the connection")
	if retired {
		sync.post(&app.retired)
	}

	goaway_code = max(u32)
	for {
		if p.have >= 9 && p.have >= 9 + (int(p.input[0]) << 16 | int(p.input[1]) << 8 | int(p.input[2])) {
			frame, _ := h2e_raw_frame(p)
			if frame.kind == 7 && len(frame.payload) >= 8 {
				goaway_code = h2e_raw_u32(frame.payload[4:8])
			}
			continue
		}
		n, error := net.recv_tcp(socket, p.input[p.have:])
		if error != nil {
			read_error = error
			break
		}
		if n <= 0 {
			break
		}
		p.have += n
	}
	e2e_close_tcp(socket)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	return
}

@(test)
h2_server_connection_error_goaway_survives_unread_input :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	code, error := h2e_raw_unread_case(t, {0, 0, 8, 6, 0, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8})
	testing.expectf(t, error == nil, "the server reset the connection: %v", error)
	testing.expect_value(t, code, u32(http2.Error_Code.Protocol_Error))
}

@(test)
h2_server_peer_goaway_error_closes_without_reset :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	_, error := h2e_raw_unread_case(t, {0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff})
	testing.expectf(t, error == nil, "the server reset the connection: %v", error)
}

@(test)
h2_server_idle_connection_sleeps :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {idle_timeout = 4 * time.Second, settings_timeout = 4 * time.Second})

	socket, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(error == nil)
	hello := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"
	sent, send_error := net.send_tcp(socket, transmute([]u8)hello)
	testing.expect(t, send_error == .None && sent == len(hello), "preface and SETTINGS sent")

	server := h2e_first_server(&app, 2 * time.Second)
	testing.expect(t, server != nil, "the connection serves")

	p := new(H2E_Raw, runtime.heap_allocator())
	defer free(p, runtime.heap_allocator())
	p.socket = socket
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	settings_ack := "\x00\x00\x00\x04\x01\x00\x00\x00\x00"
	settings, acked := false, false
	for !(settings && acked) {
		frame, ok := h2e_raw_frame(p)
		if !ok {
			break
		}
		if frame.kind == 4 && frame.flags & 1 != 0 {
			acked = true
		} else if frame.kind == 4 {
			settings = true
			_, _ = net.send_tcp(socket, transmute([]u8)settings_ack)
		}
	}
	testing.expect(t, settings && acked, "the SETTINGS exchange completed")
	if server != nil {
		before := async.h2_server_stats(server)
		began := time.tick_now()
		time.sleep(2 * time.Second)
		after := async.h2_server_stats(server)
		seconds := int(time.duration_seconds(time.tick_since(began))) + 1
		resumes := int(after.resumes - before.resumes)
		log.infof("%d resumes in %d s of silence", resumes, seconds)
		testing.expectf(t, resumes <= 2 + 2 * seconds, "%d resumes in %d s of silence", resumes, seconds)
	}

	e2e_close_tcp(socket)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_tunnels_both_ways :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {enable_connect_protocol = true})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	start := time.tick_now()
	for time.tick_since(start) < 10 * time.Second {
		send, _, _ := http2.connection_connect_protocol(&cl.c)
		if send {
			break
		}
		h2e_client_pump(&cl)
	}
	allowed, _, _ := http2.connection_connect_protocol(&cl.c)
	testing.expect(t, allowed, "the server enabled extended CONNECT")

	for path in ([]string{"/direct", "/step"}) {
		st := h2e_client_open(&cl, "CONNECT", path, false, "websocket")
		if !testing.expectf(t, st != nil, "%s opened", path) {
			continue
		}
		testing.expectf(t, h2e_client_until(&cl, st, h2e_headed), "%s answered", path)
		testing.expect_value(t, st.status, 200)

		testing.expect(t, h2e_client_send(&cl, st, "hello", false), "sent hello")
		echoed :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
			return len(st.data) >= len("echo:hello") || h2e_ended(cl, st)
		}
		testing.expectf(t, h2e_client_until(&cl, st, echoed), "%s echoed", path)
		testing.expect_value(t, string(st.data[:]), "echo:hello")

		testing.expect(t, h2e_client_send(&cl, st, "", true), "sent END_STREAM")
		testing.expectf(t, h2e_client_until(&cl, st, h2e_ended), "%s ended", path)
		testing.expect(t, st.ended && !st.reset, "ended cleanly")
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	for seen, i in ([]H2E_Tunnel_Seen{app.direct, app.step}) {
		name := "direct" if i == 0 else "step"
		testing.expectf(t, seen.calls > 0, "%s: ran", name)
		testing.expectf(t, seen.off_task == 0, "%s: always on the connection task (%d off)", name, seen.off_task)
		testing.expectf(t, seen.readable_first == 5, "%s: readable reported %d bytes", name, seen.readable_first)
		testing.expectf(t, seen.writable_first == 16384, "%s: writable reported %d", name, seen.writable_first)
		testing.expectf(t, seen.writable_after_write == 0, "%s: writable after a write %d", name, seen.writable_after_write)
		testing.expectf(t, seen.echoed == 5, "%s: echoed %d bytes", name, seen.echoed)
		testing.expectf(t, seen.finished, "%s: finished", name)
	}
}

@(test)
h2_server_tunnel_outlives_the_request_timeouts :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(
		&app,
		&r,
		{enable_connect_protocol = true, response_timeout = 200 * time.Millisecond, body_timeout = 200 * time.Millisecond},
	)
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	start := time.tick_now()
	for time.tick_since(start) < 10 * time.Second {
		send, _, _ := http2.connection_connect_protocol(&cl.c)
		if send {
			break
		}
		h2e_client_pump(&cl)
	}
	st := h2e_client_open(&cl, "CONNECT", "/step", false, "websocket")
	if testing.expect(t, st != nil, "/step opened") {
		testing.expect(t, h2e_client_until(&cl, st, h2e_headed), "/step answered")
		testing.expect_value(t, st.status, 200)
		start = time.tick_now()
		for time.tick_since(start) < time.Second && !st.reset && !st.ended {
			h2e_client_pump(&cl)
		}
		testing.expect(t, !st.reset && !st.ended, "the silent tunnel was ended by a request timeout")
		testing.expect(t, h2e_client_send(&cl, st, "hello", false), "sent hello")
		echoed :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
			return len(st.data) >= len("echo:hello") || h2e_ended(cl, st)
		}
		testing.expect(t, h2e_client_until(&cl, st, echoed), "/step echoed")
		testing.expect_value(t, string(st.data[:]), "echo:hello")
		testing.expect(t, h2e_client_send(&cl, st, "", true), "sent END_STREAM")
		testing.expect(t, h2e_client_until(&cl, st, h2e_ended), "/step ended")
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_extended_connect_other_protocol_reaches_the_handler :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {enable_connect_protocol = true})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	start := time.tick_now()
	for time.tick_since(start) < 10 * time.Second {
		send, _, _ := http2.connection_connect_protocol(&cl.c)
		if send {
			break
		}
		h2e_client_pump(&cl)
	}
	st := h2e_client_open(&cl, "CONNECT", "/udp", false, "connect-udp")
	if testing.expect(t, st != nil, "/udp opened") {
		testing.expect(t, h2e_client_until(&cl, st, h2e_headed), "/udp answered")
		testing.expect_value(t, st.status, 501)
		testing.expect(t, h2e_client_until(&cl, st, h2e_ended), "the answer ended")
		testing.expect(t, st.ended, "answered to its end, not cut short by a reset")
		reset :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
			return st.reset
		}
		testing.expect(t, h2e_client_until(&cl, st, reset), "the unfinished request was reset after the answer")
		testing.expect_value(t, st.reset_code, http2.Error_Code.No_Error)
	}
	after := h2e_client_open(&cl, "GET", "/hello", true)
	if testing.expect(t, after != nil, "/hello opened") {
		testing.expect(t, h2e_client_until(&cl, after, h2e_ended), "/hello answered")
		testing.expect_value(t, after.status, 200)
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	testing.expect_value(t, string(app.udp_protocol[:app.udp_protocol_n]), "connect-udp")
	testing.expect_value(t, string(app.udp_method[:app.udp_method_n]), "CONNECT")
}

@(test)
h2_server_takes_the_authority_from_host :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	fields := []hpack.Field {
		{":method", "GET", false},
		{":scheme", "http", false},
		{":path", "//authority/../x", false},
		{"host", "virtual.example:8080", false},
	}
	st: ^H2E_Client_Stream
	for _ in 0 ..< 1000 {
		handle, error := http2.connection_open(&cl.c, fields, true)
		if error == http2.HTTP2_Error.Limit_Exceeded {
			h2e_client_pump(&cl)
			continue
		}
		if testing.expectf(t, error == nil, "connection_open: %v", error) {
			st = &cl.streams[cl.count]
			cl.count += 1
			st^ = {handle = handle}
		}
		break
	}
	if testing.expect(t, st != nil, "the request opened") {
		testing.expect(t, h2e_client_until(&cl, st, h2e_ended), "the request was answered")
		testing.expect_value(t, st.status, 204)
		testing.expect(t, !st.reset, "answered, not reset")
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	testing.expect_value(t, string(app.authority[:app.authority_n]), "virtual.example:8080")
	testing.expect_value(t, string(app.authority_path[:app.authority_path_n]), "//authority/../x")
}

@(test)
h2_server_answers_431_to_an_oversized_request_head :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	limits := async.H2_SERVER_DEFAULT_LIMITS
	limits.header_fields = 16
	h2e_app_start(&app, &r, {limits = limits})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	fields := make([dynamic]hpack.Field, context.temp_allocator)
	append(&fields, hpack.Field{":method", "GET", false}, hpack.Field{":scheme", "http", false})
	append(&fields, hpack.Field{":path", "/hello", false}, hpack.Field{":authority", "localhost", false})
	for i in 0 ..< 20 {
		append(&fields, hpack.Field{fmt.tprintf("x-field-%d", i), "v", false})
	}
	st: ^H2E_Client_Stream
	for _ in 0 ..< 1000 {
		handle, error := http2.connection_open(&cl.c, fields[:], true)
		if error == http2.HTTP2_Error.Limit_Exceeded {
			h2e_client_pump(&cl)
			continue
		}
		if testing.expectf(t, error == nil, "connection_open: %v", error) {
			st = &cl.streams[cl.count]
			cl.count += 1
			st^ = {handle = handle}
		}
		break
	}
	if testing.expect(t, st != nil, "the request opened") {
		testing.expect(t, h2e_client_until(&cl, st, h2e_ended), "the request was answered")
		testing.expect_value(t, st.status, 431)
		testing.expect(t, !st.reset, "answered, not reset")
	}
	after := h2e_client_open(&cl, "GET", "/hello", true)
	if testing.expect(t, after != nil, "/hello opened") {
		testing.expect(t, h2e_client_until(&cl, after, h2e_ended), "/hello answered")
		testing.expect_value(t, after.status, 200)
	}
	testing.expect(t, !cl.goaway, "the connection was closed")

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect_value(t, app.handled, 1)
}

@(test)
h2_server_response_trailers :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	ok := h2e_client_open(&cl, "GET", "/trailers-ok", true)
	if testing.expect(t, ok != nil, "/trailers-ok opened") {
		testing.expect(t, h2e_client_until(&cl, ok, h2e_ended), "/trailers-ok ended")
		testing.expect(t, ok.status == 200 && !ok.reset && string(ok.data[:]) == "hello", "/trailers-ok answered")
		testing.expect_value(t, ok.trailers, 1)
		testing.expect(t, !ok.data_end, "the body ended the stream before its trailers")
	}
	empty := h2e_client_open(&cl, "GET", "/trailers-empty", true)
	if testing.expect(t, empty != nil, "/trailers-empty opened") {
		testing.expect(t, h2e_client_until(&cl, empty, h2e_ended), "/trailers-empty ended")
		testing.expect(t, empty.status == 200 && !empty.reset && string(empty.data[:]) == "hello", "/trailers-empty answered")
		testing.expect_value(t, empty.trailers, 0)
		testing.expect(t, empty.data_end, "an empty trailer list did not end the stream on DATA")
	}
	bad := h2e_client_open(&cl, "GET", "/trailers-bad", true)
	if testing.expect(t, bad != nil, "/trailers-bad opened") {
		testing.expect(t, h2e_client_until(&cl, bad, h2e_ended), "/trailers-bad ended")
		testing.expect_value(t, bad.trailers, 0)
		testing.expect(t, bad.reset && bad.reset_code == .Internal_Error, "an invalid trailer section was not reset")
	}
	cookie := h2e_client_open(&cl, "GET", "/trailers-cookie", true)
	if testing.expect(t, cookie != nil, "/trailers-cookie opened") {
		testing.expect(t, h2e_client_until(&cl, cookie, h2e_ended), "/trailers-cookie ended")
		testing.expect(t, cookie.status == 200 && !cookie.reset && string(cookie.data[:]) == "hello", "/trailers-cookie answered")
		testing.expect_value(t, cookie.trailers, 0)
		testing.expect(t, cookie.data_end, "the body ended the stream")
	}
	testing.expect_value(t, app.trailers_error, async.Error(async.HTTP_Error.Reserved_Header))
	after := h2e_client_open(&cl, "GET", "/hello", true)
	if testing.expect(t, after != nil, "/hello opened") {
		testing.expect(t, h2e_client_until(&cl, after, h2e_ended), "/hello answered")
		testing.expect_value(t, after.status, 200)
	}
	testing.expect(t, !cl.goaway, "the connection was closed")

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_hands_request_trailers_to_the_handler :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	st := h2e_client_open(&cl, "POST", "/trailers-in", false)
	if testing.expect(t, st != nil, "/trailers-in opened") {
		testing.expect(t, h2e_client_send(&cl, st, "body", false), "the body went out")
		trailers := []hpack.Field{{"grpc-status", "0", false}, {"x-checksum", "abc", false}}
		sent := false
		for _ in 0 ..< 1000 {
			error := http2.connection_send_trailers(&cl.c, st.handle, trailers)
			if error == http2.HTTP2_Error.Limit_Exceeded {
				h2e_client_pump(&cl)
				continue
			}
			sent = error == nil
			break
		}
		testing.expect(t, sent, "the trailers went out")
		testing.expect(t, h2e_client_until(&cl, st, h2e_ended), "/trailers-in answered")
		testing.expect_value(t, st.status, 204)
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	testing.expect_value(t, app.trailers_body, 4)
	testing.expect_value(t, app.trailers_in_n, 2)
	testing.expect_value(t, app.trailers_in[0], http.Header{"grpc-status", "0"})
	testing.expect_value(t, app.trailers_in[1], http.Header{"x-checksum", "abc"})
}

@(test)
h2_server_answers_431_to_oversized_request_trailers :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	limits := async.H2_SERVER_DEFAULT_LIMITS
	limits.header_fields = 16
	h2e_app_start(&app, &r, {limits = limits})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	trailers := make([dynamic]hpack.Field, context.temp_allocator)
	for i in 0 ..< 20 {
		append(&trailers, hpack.Field{fmt.tprintf("x-trailer-%d", i), "v", false})
	}
	send_trailers :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream, trailers: []hpack.Field) -> bool {
		for _ in 0 ..< 1000 {
			error := http2.connection_send_trailers(&cl.c, st.handle, trailers)
			if error == http2.HTTP2_Error.Limit_Exceeded {
				h2e_client_pump(cl)
				continue
			}
			return error == nil
		}
		return false
	}

	before := h2e_client_open(&cl, "POST", "/trailers-in", false)
	if testing.expect(t, before != nil, "/trailers-in opened") {
		testing.expect(t, h2e_client_send(&cl, before, "body", false), "the body went out")
		testing.expect(t, send_trailers(&cl, before, trailers[:]), "the trailers went out")
		testing.expect(t, h2e_client_until(&cl, before, h2e_ended), "/trailers-in answered")
		testing.expect_value(t, before.status, 431)
		testing.expect(t, !before.reset, "answered, not reset")
	}
	after := h2e_client_open(&cl, "POST", "/duplex", false)
	if testing.expect(t, after != nil, "/duplex opened") {
		testing.expect(t, h2e_client_until(&cl, after, h2e_headed), "/duplex answered its head")
		testing.expect_value(t, after.status, 200)
		testing.expect(t, send_trailers(&cl, after, trailers[:]), "the trailers went out")
		testing.expect(t, h2e_client_until(&cl, after, h2e_ended), "/duplex ended")
		testing.expect(t, after.reset && after.reset_code == .Enhance_Your_Calm, "trailers after the head did not reset the stream")
	}
	next := h2e_client_open(&cl, "GET", "/hello", true)
	if testing.expect(t, next != nil, "/hello opened") {
		testing.expect(t, h2e_client_until(&cl, next, h2e_ended), "/hello answered")
		testing.expect_value(t, next.status, 200)
	}
	testing.expect(t, !cl.goaway, "the connection was closed")

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect_value(t, app.body_error, async.Error(.Capacity))
	testing.expect_value(t, app.trailers_in_n, 0)
}

@(test)
h2_server_peer_loss_mid_request_reaches_the_handler :: proc(t: ^testing.T) {
	for close_socket in ([2]bool{true, false}) {
		r: async.Runtime
		h2e_runtime(&r)
		app: H2E_App
		h2e_app_start(&app, &r, {})
		cl: H2E_Client
		h2e_client_init(&cl, app.port)

		st := h2e_client_open(&cl, "POST", "/hold", false, content_length = "3")
		start := time.tick_now()
		for !intrinsics.atomic_load(&app.hold_open) && time.tick_since(start) < 10 * time.Second {
			h2e_client_pump(&cl)
		}
		testing.expect(t, st != nil && intrinsics.atomic_load(&app.hold_open), "the request reached its handler")
		if close_socket {
			e2e_close_tcp(cl.socket)
			cl.socket = {}
		} else if st != nil {
			id := st.handle.stream_id
			frame := [14]u8{0, 0, 5, 0, 0, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id), '1', '2', '3', '4', '5'}
			_, sent := net.send_tcp(cl.socket, frame[:])
			testing.expect_value(t, sent, nil)
			testing.expect(t, h2e_client_until(&cl, st, h2e_ended), "the request was reset")
			testing.expect(t, st.reset && st.reset_code == .Protocol_Error, "the request was not reset with PROTOCOL_ERROR")
			after := h2e_client_open(&cl, "GET", "/hello", true)
			if testing.expect(t, after != nil, "/hello opened") {
				testing.expect(t, h2e_client_until(&cl, after, h2e_ended), "/hello answered")
				testing.expect_value(t, after.status, 200)
			}
		}
		start = time.tick_now()
		for !intrinsics.atomic_load(&app.hold_reset) && time.tick_since(start) < 10 * time.Second {
			if !close_socket {
				h2e_client_pump(&cl)
			} else {
				time.sleep(time.Millisecond)
			}
		}
		testing.expectf(t, intrinsics.atomic_load(&app.hold_reset), "close %v: the handler saw closed and reset", close_socket)
		if close_socket {
			testing.expect(t, sync.sema_wait_with_timeout(&app.retired, 10 * time.Second), "the connection retired")
			sync.post(&app.retired)
		}

		if !close_socket {
			h2e_client_destroy(&cl)
		} else {
			assert(http2.connection_destroy(&cl.c) == nil)
			for &s in cl.streams[:cl.count] {
				delete(s.data)
			}
		}
		h2e_app_stop(t, &app)
		end_runtime(t, &r)
		testing.expectf(t, app.hold_read != nil && app.hold_read != .Pending, "close %v: a read after the end said %v", close_socket, app.hold_read)
	}
}

@(test)
h2_server_resets_a_response_short_of_its_length :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	short := h2e_client_open(&cl, "GET", "/short", true)
	if testing.expect(t, short != nil, "/short opened") {
		testing.expect(t, h2e_client_until(&cl, short, h2e_ended), "/short ended")
		testing.expect(t, short.reset && !short.data_end, "the short response ended as if it were whole")
		testing.expectf(t, len(short.data) <= 4, "%d octets", len(short.data))
	}
	after := h2e_client_open(&cl, "GET", "/hello", true)
	if testing.expect(t, after != nil, "/hello opened") {
		testing.expect(t, h2e_client_until(&cl, after, h2e_ended), "/hello answered")
		testing.expect_value(t, after.status, 200)
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_sends_trailers_after_a_body_held_by_the_window :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port, window = 16384)

	st := h2e_client_open(&cl, "GET", "/trailers-big", true)
	if testing.expect(t, st != nil, "/trailers-big opened") {
		testing.expect(t, h2e_client_until(&cl, st, h2e_ended, 20 * time.Second), "/trailers-big ended")
		testing.expect(t, st.status == 200 && !st.reset, "/trailers-big answered")
		testing.expect_value(t, len(st.data), H2E_UPLOAD)
		testing.expect_value(t, st.trailers, 1)
		testing.expect(t, !st.data_end, "a DATA frame ended the stream before the trailers")
	}
	testing.expect_value(t, app.trailers_error, nil)

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_tunnel_wakes_at_its_deadline :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {enable_connect_protocol = true})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	start := time.tick_now()
	for time.tick_since(start) < 10 * time.Second {
		send, _, _ := http2.connection_connect_protocol(&cl.c)
		if send {
			break
		}
		h2e_client_pump(&cl)
	}
	st := h2e_client_open(&cl, "CONNECT", "/timer", false, "websocket")
	if testing.expect(t, st != nil, "/timer opened") {
		testing.expect(t, h2e_client_until(&cl, st, h2e_headed), "/timer answered")
		testing.expect(t, h2e_client_until(&cl, st, h2e_ended), "the step finished the tunnel")
		testing.expect(t, st.ended && !st.reset, "ended cleanly")
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	testing.expect(t, app.timer_fired != {}, "the 200 ms wake-up stepped the tunnel")
	waited := time.tick_diff(app.timer_set, app.timer_fired)
	testing.expectf(t, waited >= 200 * time.Millisecond && waited < 2 * time.Second, "stepped %v after the wake-up was set", waited)
	testing.expect(t, app.past_fired != {}, "a past deadline stepped the tunnel")
	late := time.tick_diff(app.past_set, app.past_fired)
	testing.expectf(t, late < 2 * time.Second, "a past deadline stepped it after %v", late)
}

@(test)
h2_server_tunnel_peer_reset_is_peer_reset :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {enable_connect_protocol = true})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	start := time.tick_now()
	for time.tick_since(start) < 10 * time.Second {
		send, _, _ := http2.connection_connect_protocol(&cl.c)
		if send {
			break
		}
		h2e_client_pump(&cl)
	}
	for path in ([]string{"/direct", "/step"}) {
		st := h2e_client_open(&cl, "CONNECT", path, false, "websocket")
		if !testing.expectf(t, st != nil, "%s opened", path) {
			continue
		}
		testing.expectf(t, h2e_client_until(&cl, st, h2e_headed), "%s answered", path)
		testing.expect(t, h2e_client_send(&cl, st, "hello", false), "sent hello")
		echoed :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
			return len(st.data) >= len("echo:hello") || h2e_ended(cl, st)
		}
		testing.expectf(t, h2e_client_until(&cl, st, echoed), "%s echoed", path)
		testing.expect_value(t, http2.connection_reset(&cl.c, st.handle, .Cancel), nil)
		for _ in 0 ..< 20 {
			h2e_client_pump(&cl)
			time.sleep(5 * time.Millisecond)
		}
	}
	hello := h2e_client_open(&cl, "GET", "/hello", true)
	testing.expect(t, hello != nil && h2e_client_until(&cl, hello, h2e_ended), "a later request completes")
	if hello != nil {
		testing.expect_value(t, hello.status, 200)
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)

	for seen, i in ([]H2E_Tunnel_Seen{app.direct, app.step}) {
		name := "direct" if i == 0 else "step"
		testing.expectf(t, seen.read_error == .Peer_Reset, "%s: the tunnel's read after the reset: %v", name, seen.read_error)
		testing.expectf(t, seen.failure == .Peer_Reset, "%s: h2_tunnel_failure(...): %v", name, seen.failure)
		testing.expectf(t, seen.peer_code == u32(http2.Error_Code.Cancel), "%s: the peer's code: %v", name, seen.peer_code)
	}
}

@(test)
h2_server_answers_after_deferred_work :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	st := h2e_client_open(&cl, "GET", "/defer", true)
	testing.expect(t, st != nil && h2e_client_until(&cl, st, h2e_ended), "the deferred request completed")
	if st != nil {
		testing.expect_value(t, st.status, 200)
		testing.expect_value(t, string(st.data[:]), "deferred\n")
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect_value(t, app.deferred, 1)
	testing.expect_value(t, app.off_task, 0)
}

@(test)
h2_server_serves_over_tls :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl)
	if !has_curl {
		return
	}
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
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
	command := [?]string {
		curl, "-sS", "-k", "--http2", "--max-time", "20",
		"-w", "%{http_version} %{response_code}", "-o", "-", fmt.tprintf("https://127.0.0.1:%d/hello", app.port),
	}
	code, output, ok := h2e_execute(command[:])
	testing.expectf(t, ok && code == 0, "TLS curl: %d %s", code, output)
	testing.expectf(t, output == "hello\n2 200", "an HTTP/2 answer over TLS: %q", output)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect_value(t, app.final[0].streams_total, 1)
	testing.expect(t, app.quiescent[0], "the TLS Stream was quiescent when its task retired")
	testing.expect(t, async.certificate_destroy(store) == nil, "store destroyed")
}

H2E_SETTINGS_TIMEOUT :: 200 * time.Millisecond
H2E_SETTINGS_WAIT :: 100 * H2E_SETTINGS_TIMEOUT
@(test)
h2_server_settings_timeout_ends_the_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 3 * H2E_SETTINGS_WAIT)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {settings_timeout = H2E_SETTINGS_TIMEOUT})

	start := time.tick_now()
	socket, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(error == nil)
	assert(net.set_option(socket, .Receive_Timeout, H2E_SETTINGS_WAIT) == nil)
	hello := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"
	sent, send_error := net.send_tcp(socket, transmute([]u8)hello)
	testing.expect(t, send_error == .None && sent == len(hello), "preface and SETTINGS sent")

	received: [dynamic]u8
	defer delete(received)
	buffer: [4096]u8
	ended: net.TCP_Recv_Error
	for time.tick_since(start) < H2E_SETTINGS_WAIT {
		n, recv_error := net.recv_tcp(socket, buffer[:])
		if recv_error != .None || n == 0 {
			ended = recv_error
			break
		}
		append(&received, ..buffer[:n])
	}
	elapsed := time.tick_since(start)
	log.infof("the connection closed %v after the preface (%v), the settings timeout being %v", elapsed, ended, H2E_SETTINGS_TIMEOUT)
	testing.expectf(t, ended != .Timeout && elapsed < H2E_SETTINGS_WAIT, "the server closed the connection: %v after %v", ended, elapsed)
	testing.expectf(t, elapsed >= H2E_SETTINGS_TIMEOUT - 50 * time.Millisecond, "closed after %v, before the settings timeout", elapsed)

	code := -1
	for at := 0; at + 9 <= len(received); {
		length := int(received[at]) << 16 | int(received[at + 1]) << 8 | int(received[at + 2])
		if at + 9 + length > len(received) {
			break
		}
		if received[at + 3] == 7 && length >= 8 {
			payload := received[at + 9:]
			code = int(payload[4]) << 24 | int(payload[5]) << 16 | int(payload[6]) << 8 | int(payload[7])
		}
		at += 9 + length
	}
	testing.expectf(t, code == int(http2.Error_Code.Settings_Timeout), "GOAWAY code %d", code)

	e2e_close_tcp(socket)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect_value(t, app.failures[0], async.H2_Error_Code.Settings_Timeout)
}

@(test)
h2_server_body_timeout_answers_408 :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {body_timeout = 300 * time.Millisecond})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	stalled := h2e_client_open(&cl, "POST", "/echo", false)
	testing.expect(t, stalled != nil, "opened the stalled POST")
	if stalled != nil {
		start := time.tick_now()
		reset :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
			return st.reset || st.ended
		}
		testing.expect(t, h2e_client_until(&cl, stalled, reset), "the stalled stream ended")
		testing.expect_value(t, stalled.status, 408)
		testing.expect(t, stalled.ended, "the 408 ended the response")
		elapsed := time.tick_since(start)
		testing.expectf(t, elapsed >= 250 * time.Millisecond, "answered after %v", elapsed)
		reset_after :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
			return st.reset
		}
		testing.expect(t, h2e_client_until(&cl, stalled, reset_after), "the open request was reset after the answer")
		testing.expect_value(t, stalled.reset_code, http2.Error_Code.No_Error)
	}
	hello := h2e_client_open(&cl, "GET", "/hello", true)
	testing.expect(t, hello != nil && h2e_client_until(&cl, hello, h2e_ended), "a later request completes")
	if hello != nil {
		testing.expect_value(t, hello.status, 200)
		testing.expect(t, !hello.reset, "not reset")
	}
	testing.expect(t, !cl.eof && !cl.goaway, "the connection stayed open")

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_response_timeout_resets_an_unanswered_request :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {response_timeout = 300 * time.Millisecond})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	held := h2e_client_open(&cl, "GET", "/hold", true)
	testing.expect(t, held != nil, "opened the GET")
	if held != nil {
		start := time.tick_now()
		reset :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
			return st.reset || st.ended
		}
		testing.expect(t, h2e_client_until(&cl, held, reset), "the unanswered stream ended")
		testing.expect(t, held.reset, "it was reset")
		testing.expect_value(t, held.reset_code, http2.Error_Code.Cancel)
		elapsed := time.tick_since(start)
		testing.expectf(t, elapsed >= 250 * time.Millisecond && elapsed < 5 * time.Second, "reset after %v", elapsed)
	}
	hello := h2e_client_open(&cl, "GET", "/hello", true)
	testing.expect(t, hello != nil && h2e_client_until(&cl, hello, h2e_ended), "a later request completes")
	if hello != nil {
		testing.expect_value(t, hello.status, 200)
		testing.expect(t, !hello.reset, "not reset")
	}
	testing.expect(t, !cl.eof && !cl.goaway, "the connection stayed open")

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect(t, app.hold_reset, "the handler saw closed and reset")
	testing.expect_value(t, app.hold_read, .Deadline_Exceeded)
}

@(test)
h2_server_answers_413_to_a_declared_body_over_its_limit :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {max_request_body_bytes = 16})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	big := h2e_client_open(&cl, "POST", "/echo", false, content_length = "100")
	testing.expect(t, big != nil, "opened the POST")
	if big != nil {
		testing.expect(t, h2e_client_until(&cl, big, h2e_ended), "the POST ended")
		testing.expect_value(t, big.status, 413)
		testing.expect(t, !big.reset || big.reset_code == .No_Error, "reset, if at all, with NO_ERROR")
	}
	testing.expect_value(t, intrinsics.atomic_load(&app.handled), 0)

	hello := h2e_client_open(&cl, "GET", "/hello", true)
	testing.expect(t, hello != nil && h2e_client_until(&cl, hello, h2e_ended), "a later request completes")
	if hello != nil {
		testing.expect_value(t, hello.status, 200)
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_ends_a_body_that_grows_past_its_limit :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {max_request_body_bytes = 16})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	post := h2e_client_open(&cl, "POST", "/echo", false)
	testing.expect(t, post != nil, "opened the POST")
	if post != nil {
		testing.expect(t, h2e_client_send(&cl, post, "0123456789", false), "first 10 bytes")
		testing.expect(t, h2e_client_send(&cl, post, "0123456789", false), "10 more, past 16")
		testing.expect(t, h2e_client_until(&cl, post, h2e_ended), "the POST ended")
		testing.expect_value(t, post.status, 413)
		testing.expect(t, !post.reset || post.reset_code == .No_Error, "reset, if at all, with NO_ERROR")
	}
	testing.expect_value(t, app.body_error, .Capacity)

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_cancels_an_answered_request_whose_body_grows_past_its_limit :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {max_request_body_bytes = 16})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	post := h2e_client_open(&cl, "POST", "/endless", false)
	testing.expect(t, post != nil, "opened the POST")
	if post != nil {
		testing.expect(t, h2e_client_until(&cl, post, h2e_headed), "the response head arrived")
		testing.expect_value(t, post.status, 200)
		testing.expect(t, h2e_client_send(&cl, post, "01234567890123456789", false), "20 bytes, past 16")
		reset :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
			return st.reset
		}
		testing.expect(t, h2e_client_until(&cl, post, reset), "the stream was reset")
		testing.expect_value(t, post.reset_code, http2.Error_Code.Cancel)
		start := time.tick_now()
		for intrinsics.atomic_load(&app.resets) == 0 && time.tick_since(start) < 10 * time.Second {
			h2e_client_pump(&cl)
		}
		testing.expect_value(t, app.reset_read, .Capacity)
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_cancel_mid_request :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	st := h2e_client_open(&cl, "GET", "/hold", true)
	start := time.tick_now()
	for !intrinsics.atomic_load(&app.hold_open) && time.tick_since(start) < 10 * time.Second {
		h2e_client_pump(&cl)
	}
	testing.expect(t, st != nil && intrinsics.atomic_load(&app.hold_open), "the request reached its handler")
	sync.lock(&app.mu)
	c := app.conns[0]
	sync.unlock(&app.mu)
	if c != nil {
		async.cancel(&r, &c.task)
		closed :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
			return cl.eof
		}
		testing.expect(t, h2e_client_until(&cl, st, closed), "the connection closed")
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect(t, app.hold_reset, "the handler saw closed and reset")
	testing.expect(t, app.quiescent[0], "the Stream was quiescent when the task retired")
}

h2e_refusing_allocator :: proc() -> mem.Allocator {
	return {
		procedure = proc(
			data: rawptr,
			mode: mem.Allocator_Mode,
			size, alignment: int,
			old_memory: rawptr,
			old_size: int,
			location := #caller_location,
		) -> (
			[]byte,
			mem.Allocator_Error,
		) {
			if (mode == .Alloc || mode == .Alloc_Non_Zeroed) && size == H2E_REFUSED_BYTES {
				return nil, .Out_Of_Memory
			}
			return runtime.heap_allocator_proc(nil, mode, size, alignment, old_memory, old_size, location)
		},
	}
}

@(test)
h2_server_resets_a_stream_whose_body_it_cannot_copy :: proc(t: ^testing.T) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {allocator = h2e_refusing_allocator()})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	refused := h2e_client_open(&cl, "GET", "/refused", true)
	testing.expect(t, refused != nil, "opened /refused")
	if refused != nil {
		testing.expect(t, h2e_client_until(&cl, refused, h2e_ended, 5 * time.Second), "the stream ended")
		testing.expect(t, refused.reset, "with a reset")
		testing.expect_value(t, refused.reset_code, http2.Error_Code.Internal_Error)
	}

	hello := h2e_client_open(&cl, "GET", "/hello", true)
	testing.expect(t, hello != nil && h2e_client_until(&cl, hello, h2e_ended), "a later request completes")
	if hello != nil {
		testing.expect_value(t, hello.status, 200)
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

H2E_Curl_Job :: struct {
	command: []string,
	exit:    int,
}

@(test)
h2_server_cancel_over_tls_waits_instead_of_spinning :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl)
	if !has_curl {
		return
	}
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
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
	job := new(H2E_Curl_Job)
	defer free(job)
	job.command = []string{curl, "-sS", "-k", "--http2", "--max-time", "10", "-o", "/dev/null", fmt.aprintf("https://127.0.0.1:%d/hold", app.port, allocator = allocator)}
	defer delete(job.command[len(job.command) - 1], allocator)
	worker := thread.create_and_start_with_poly_data(job, proc(job: ^H2E_Curl_Job) {
		job.exit, _, _ = h2e_execute(job.command)
	})
	start := time.tick_now()
	for !intrinsics.atomic_load(&app.hold_open) && time.tick_since(start) < 10 * time.Second {
		time.sleep(time.Millisecond)
	}
	testing.expect(t, intrinsics.atomic_load(&app.hold_open), "the request reached its handler")
	sync.lock(&app.mu)
	c := app.conns[0]
	sync.unlock(&app.mu)
	if c != nil {
		async.cancel(&r, &c.task)
	}
	thread.join(worker)
	thread.destroy(worker)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	if c != nil {
		cancels := app.cancels[0]
		log.infof("on_cancel ran %d times for a TLS connection", cancels)
		testing.expectf(t, cancels <= 8, "on_cancel ran %d times", cancels)
	}
	testing.expect(t, app.hold_reset, "the handler saw closed and reset")
	testing.expect(t, async.certificate_destroy(store) == nil, "store destroyed")
}

h2e_interim :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
	return st.interims > 0 || st.status != 0 || st.reset
}

@(test)
h2_server_sends_100_continue_at_the_first_body_read :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)
	expect := []hpack.Field{{"expect", "100-continue", false}}

	echo := h2e_client_open(&cl, "POST", "/echo", false, extra = expect)
	if testing.expect(t, echo != nil, "opened the POST") {
		testing.expect(t, h2e_client_until(&cl, echo, h2e_interim, 10 * time.Second), "a head came")
		testing.expect_value(t, echo.interims, 1)
		testing.expect_value(t, echo.interim, 100)
		testing.expect_value(t, echo.status, 0)
		testing.expect(t, h2e_client_send(&cl, echo, "body", true), "sent the body")
		testing.expect(t, h2e_client_until(&cl, echo, h2e_ended, 10 * time.Second), "answered")
		testing.expect_value(t, echo.status, 200)
		testing.expect_value(t, string(echo.data[:]), "body")
		testing.expect_value(t, echo.interims, 1)
	}

	hello := h2e_client_open(&cl, "POST", "/hello", false, extra = expect)
	if testing.expect(t, hello != nil, "opened the unread POST") {
		testing.expect(t, h2e_client_until(&cl, hello, h2e_headed, 10 * time.Second), "answered")
		testing.expect_value(t, hello.status, 200)
		testing.expect_value(t, hello.interims, 0)
	}

	empty := h2e_client_open(&cl, "POST", "/echo", true, extra = expect)
	if testing.expect(t, empty != nil, "opened the POST without a body") {
		testing.expect(t, h2e_client_until(&cl, empty, h2e_ended, 10 * time.Second), "answered")
		testing.expect_value(t, empty.status, 200)
		testing.expect_value(t, len(empty.data), 0)
		testing.expect_value(t, empty.interims, 0)
	}
	testing.expect(t, !cl.eof && !cl.goaway, "the connection stayed open")

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_body_timeout_holds_after_a_100_continue :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {body_timeout = 300 * time.Millisecond})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)
	expect := []hpack.Field{{"expect", "100-continue", false}}

	start := time.tick_now()
	stalled := h2e_client_open(&cl, "POST", "/echo", false, extra = expect)
	if testing.expect(t, stalled != nil, "opened the POST") {
		testing.expect(t, h2e_client_until(&cl, stalled, h2e_interim, 10 * time.Second), "a head came")
		testing.expect_value(t, stalled.interim, 100)
		testing.expect(t, h2e_client_until(&cl, stalled, h2e_ended, 10 * time.Second), "the stalled stream ended")
		testing.expect_value(t, stalled.status, 408)
		elapsed := time.tick_since(start)
		testing.expectf(t, elapsed >= 250 * time.Millisecond && elapsed < 5 * time.Second, "answered after %v", elapsed)
	}
	hello := h2e_client_open(&cl, "GET", "/hello", true)
	testing.expect(t, hello != nil && h2e_client_until(&cl, hello, h2e_ended), "a later request completes")
	if hello != nil {
		testing.expect_value(t, hello.status, 200)
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_defers_its_no_error_reset_behind_a_large_early_response :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	st := h2e_client_open(&cl, "POST", "/big", false, content_length = "100000")
	if testing.expect(t, st != nil, "opened the POST") {
		testing.expect(t, h2e_client_send(&cl, st, "the first part of the body", false), "sent part of the body")
		testing.expect(t, h2e_client_until(&cl, st, h2e_ended, 20 * time.Second), "the response ended")
		testing.expect_value(t, st.status, 200)
		testing.expectf(t, len(st.data) == H2E_BIG && st.data_end, "%d of %d octets, END_STREAM %v", len(st.data), H2E_BIG, st.data_end)
		start := time.tick_now()
		for !st.reset && time.tick_since(start) < 2 * time.Second {
			h2e_client_pump(&cl)
		}
		testing.expect(t, st.reset && st.reset_code == .No_Error, "the upload was not stopped with NO_ERROR")
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

@(test)
h2_server_no_continue_sends_no_interim :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {no_continue = true})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)
	expect := []hpack.Field{{"expect", "100-continue", false}}

	echo := h2e_client_open(&cl, "POST", "/echo", false, extra = expect)
	if testing.expect(t, echo != nil, "opened the POST") {
		testing.expect(t, !h2e_client_until(&cl, echo, h2e_interim, 500 * time.Millisecond), "no head came")
		testing.expect_value(t, echo.interims, 0)
		testing.expect(t, h2e_client_send(&cl, echo, "body", true), "sent the body")
		testing.expect(t, h2e_client_until(&cl, echo, h2e_ended, 10 * time.Second), "answered")
		testing.expect_value(t, echo.status, 200)
		testing.expect_value(t, string(echo.data[:]), "body")
		testing.expect_value(t, echo.interims, 0)
	}
	testing.expect(t, !cl.eof && !cl.goaway, "the connection stayed open")

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}
