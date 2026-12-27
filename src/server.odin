package async

import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:time"
import "budget"
import http_api "http"
import owned_api "owned"
import rt "runtime"
import tls_api "tls"

@(thread_local)
server_date_cache: HTTP_Date_Cache

server_date :: proc(dst: []u8) -> string {
	return http_api.date_cached(dst, &server_date_cache, server_date_clock())
}

server_date_clock :: proc "contextless" () -> time.Time {
	t: posix.timespec
	posix.clock_gettime(SERVER_DATE_CLOCK, &t)

	return { _nsec = i64(t.tv_sec) * 1e9 + i64(t.tv_nsec) }
}

when ODIN_OS == .Linux {
	SERVER_DATE_CLOCK :: posix.Clock(5)
} else {
	SERVER_DATE_CLOCK :: posix.Clock.REALTIME
}

Protocol :: enum {
	HTTP1,
	HTTP2,
	HTTP3,
}

SERVER_DEFAULT_BACKLOG :: 128

SERVER_DEFAULT_HANDSHAKES :: 128

SERVER_HANDSHAKES_OFF :: -1

SERVER_ENCODERS_OFF :: -1

SERVER_HANDSHAKE_EVICT_QUIET :: time.Second

SERVER_DEFAULT_MIN_HANDSHAKE_TIMEOUT :: 2 * time.Second

SERVER_HANDSHAKE_SCALE_FROM :: 50

SERVER_HANDSHAKE_SWEEP :: 100 * time.Millisecond

SERVER_RECORD_EVICT_QUIET :: time.Second

SERVER_DEFAULT_RECORD_MIN_RATE :: 500
SERVER_RECORD_EVICT_BATCH :: 16
SERVER_RECORD_TEND :: 50 * time.Millisecond

SERVER_DEFAULT_RECORD_WAIT_TIMEOUT :: 10 * time.Second

SERVER_RECORD_WAIT_SHED :: 2

Server_Config :: struct {
	endpoint:          net.Endpoint,
	backlog:           int,
	tls:               Maybe(Accept_TLS_Config),
	protocols:         bit_set[Protocol],
	quic_port:         int,
	max_connections:   int,
	max_connections_per_address: int,
	max_handshakes:      int,
	min_handshake_timeout: time.Duration,
	max_encoders:        int,
	record_wait_timeout: time.Duration,
	record_min_rate:     int,
	record_wait_shed:    int,
	memory_limit:        i64,
	request_bytes:       int,
	max_connection_duration: time.Duration,
	scope:             Budget_Scope,
	connection_limits: Budget_Limits,
	http1:             H1_Server_Config,
	http2:             H2_Server_Config,
	http3:             H3_Server_Config,
	websocket:         bool,
	websocket_limits:  WS_Session_Config,
	no_continue:       bool,
	allocator:         mem.Allocator,
}

Server_Request :: struct {
	user:      rawptr,
	_via:      union {
		Server_H1,
		Server_H2,
		Server_H3,
	},
	_server:   ^Server,
	_owner:    ^Server_Connection,
	_closed:   bool,
	_reset:    bool,
	_reason:   Error,
	_exchange: ^Exchange_Body,
	_ws:       ^WS_Session,
	_ws_end:   WS_Close,
	_answer:   Exchange_Body,
	_owned:    bool,
	_inline:   bool,
	_answered: bool,
	_finished: bool,
	_peer:     Peer_Identity,
}

Server_Response :: struct {
	_request: Server_Request,
}

Handler :: #type proc(
	request: ^Server_Request,
	response: ^Server_Response,
	user: rawptr,
) -> Resume_Result

Server :: struct {
	_self:        ^Server,
	_runtime:     ^Runtime,
	_task:        ^Task,
	_config:      Server_Config,
	_handler:     Handler,
	_user:        rawptr,
	_allocator:   mem.Allocator,
	_alpn:        [2]string,
	_alpn_count:  int,
	_tcp:         bool,
	_listener:    Socket,
	_listening:   bool,
	_port:        int,
	_h3:          H3_Server,
	_h3_on:       bool,
	_quic_port:   int,
	_h3_stats:    H3_Server_Stats,
	_signal:      Signal,
	_mutex:       sync.Mutex,
	_connections: [dynamic]^Server_Connection,
	_max:         int,
	_handshakes:  int,
	_handshake_swept: time.Tick,
	_handshake_cuts:  int,
	_orphans:     int,
	_h2_heap_bytes: int,
	_held:        bool,
	_parked:      net.TCP_Socket,
	_parked_on:   bool,
	_coding:      Coding_Limit,
	_codecs_since: time.Tick,
	_record_waits:     int,
	_record_evictions: int,
	_record_wait_cuts: int,
	_record_wait_sheds: int,
	_tend_last:       time.Tick,
	_gauge:       Load_Gauge,
	_records:     TLS_Record_Pool,
	_plan:        Server_Memory_Plan,
	_region:      budget.Region,
	_padding:     i64,
	_blocks:      Block_Pools,
	_h3_requests: H3_Request_Pools,
	_records_pools: Server_Record_Pools,
	_slot_waiter: budget.Block_Waiter,
	_load:        Load_Source,
	_ws_load:     Load_Source,
	_accepted:    bool,
	_retry:       Deadline,
	_stop_at:     i64,
	_stop_epoch:  u64,
	_shutdown:    bool,
	_draining:    bool,
	_stop:        Deadline,
	_stragglers:  bool,
	_cancelled:   bool,
	_failure:     Error,
	_gate:        Any_Thread_Gate,
}

server_failure :: proc(s: ^Server) -> Error {
	if !server_valid(s) {
		return nil
	}

	return s._failure
}

Server_H1 :: struct {
	connection: ^H1_Server,
	request:    ^H1_Request,
}

Server_H2 :: struct {
	server:  ^H2_Server,
	request: ^H2_Request,
}

Server_H3 :: struct {
	listener: ^H3_Server,
	request:  ^H3_Request,
}

Server_Connection :: struct {
	task:     Task,
	server:   ^Server,
	signal:   Signal,
	socket:   Socket,
	stream:   Stream,
	phase:    Server_Connection_Phase,
	h1:       H1_Server,
	h2:       ^H2_Server,
	protocol: Protocol,
	peer:     net.Address,
	handshake: bool,
	waited:       bool,
	waited_since: time.Tick,
	hello:     bool,
	awaiting:       bool,
	awaiting_since: time.Tick,
	awaited:        time.Duration,
	_load:     Load_Source,
	_heap:     Budget_Slot_Heap,
	_records:  TLS_Record_Source,
	unit_parked_at:  i64,
	unit_parked_for: i64,
	unit_moved:      i64,
	unit_moved_from: int,
	serving:  bool,
	aborted:  bool,
	closing:  Deadline,
	request:  Server_Request,
	active:   bool,
	deferred: Deferred,
	deferred_begun: bool,
	going_away: bool,
	idle:     bool,
	exchanged: bool,
}

Server_Connection_Phase :: enum u8 {
	Begin,
	Handshake,
	Choose,
	Serve_H1,
	Serve_H2,
	Serve_WS,
	Close,
	Abort,
	Quiesce,
	Finished,
}

SERVER_ACCEPT_BATCH :: 64
SERVER_ACCEPT_RETRY :: 100 * time.Millisecond
SERVER_CLOSE_TIMEOUT :: 5 * time.Second

Server_Accept_Action :: enum {
	Fatal,
	Retry,
	Backoff,
}

server_begin :: proc(
	s: ^Server,
	task: ^Task,
	config: Server_Config,
	handler: Handler,
	user: rawptr,
) -> Error {
	if s == nil || task == nil || task.runtime == nil || handler == nil {
		return General_Error.Invalid_Config
	}

	if s._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	r := task.runtime
	settings, valid := server_config_resolve(r, config)

	if !valid {
		return General_Error.Invalid_Config
	}

	s^ = {
		_runtime   = r,
		_task      = task,
		_config    = settings,
		_handler   = handler,
		_user      = user,
		_allocator = settings.allocator,
		_max       = settings.max_connections,
		_tcp       = settings.protocols & { .HTTP1, .HTTP2 } != {},
		_coding    = { max_encoders = max(settings.max_encoders, 0) },
	}

	workers := rt.worker_count(r)

	if s._config.memory_limit == 0 {
		s._config.memory_limit = server_memory_limit_default()
	} else if !server_memory_limit_allowed(s._config.memory_limit) {
		s^ = {}
		return General_Error.Invalid_Config
	}

	if s._config.memory_limit <= 0 {
		s^ = {}
		return General_Error.Invalid_Config
	}

	if config.max_connections == 0 {
		needs := server_memory_shape(settings, workers)
		fit := server_memory_connections(s._config.memory_limit, needs)
		settings.max_connections = min(settings.max_connections, fit)
		s._config.max_connections = settings.max_connections
		s._max = settings.max_connections
	}

	shape := server_memory_shape(settings, workers)
	s._plan = server_memory_plan(s._config.memory_limit, shape)
	s._h2_heap_bytes = server_connection_heap_bytes(shape)

	if s._plan.shortfall_bytes > 0 {
		s^ = {}
		return General_Error.Invalid_Config
	}

	if error := server_memory_begin(s, workers); error != nil {
		s^ = {}
		return error
	}

	s._ws_load = { gauge = &s._gauge, backing = settings.allocator }
	s._alpn, s._alpn_count = server_alpn(settings.protocols)
	s._connections = make([dynamic]^Server_Connection, 0, s._max, settings.allocator)

	signal_error: Error
	s._signal, signal_error = signal_create(r, task)
	if signal_error != nil {
		delete(s._connections)
		server_memory_end(s)
		s^ = {}
		return signal_error
	}

	s._self = s

	if s._tcp {
		backlog := settings.backlog
		listener, error := listen(r, task, settings.endpoint, backlog)

		if error == nil {
			endpoint, bound := bound_endpoint(listener)

			if bound != nil {
				_ = close(listener)
				error = bound
			} else {
				s._listener, s._listening, s._port = listener, true, endpoint.port
			}
		}

		if error != nil {
			server_release(s)
			return error_from_runtime(error)
		}
	}

	if .HTTP3 in settings.protocols {
		h3 := settings.http3
		h3.endpoint = { settings.endpoint.address, settings.quic_port }
		if h3.certificates == nil && h3.get_certificate == nil {
			h3.certificates = settings.tls.?.certificates
			h3.get_certificate = settings.tls.?.get_certificate
			h3.get_certificate_user = settings.tls.?.get_certificate_user
		}

		if h3.client_auth == nil {
			h3.client_auth = settings.tls.?.client_auth
		}

		if h3.tickets == nil {
			h3.tickets = settings.tls.?.tickets
		}

		if h3.allocator.procedure == nil {
			h3.allocator = settings.allocator
		}

		s._load = { gauge = &s._gauge, backing = h3.allocator }
		h3.allocator = load_allocator(&s._load)
		h3.handshake_admit = server_h3_handshake_admit
		h3.handshake_release = server_h3_handshake_release
		h3.handshake_limit = server_h3_handshake_limit
		h3.handshake_pressed = server_h3_handshake_pressed
		h3.handshake_user = s
		h3.request_pools = &s._h3_requests
		h3.record_blocks = &s._blocks
		if h3.listeners == 0 {
			h3.listeners = h3_default_listeners(s._runtime)
		}

		if error := h3_server_begin(&s._h3, task, h3, server_h3_handler, s); error != nil {
			server_release(s)
			return error
		}

		s._h3_on = true
		s._quic_port = h3_server_port(&s._h3)
		s._h3_stats = h3_server_stats(&s._h3)
	}

	return {}
}

server_resume :: proc(s: ^Server) -> Resume_Result {
	if !server_valid(s) {
		return .Done
	}

	if !owner_resume(s._task, "server_resume") {
		return .Done
	}

	result := Resume_Result.Waiting

	if sync.atomic_load(&s._shutdown) && !sync.atomic_load(&s._draining) {
		server_drain(s)
	}

	result = server_combine(result, server_records_tend(s))

	if !sync.atomic_load(&s._draining) && s._listening {
		result = server_combine(result, server_accept(s))
	}

	if s._h3_on {
		if step := h3_server_resume(&s._h3); step == .Done {
			if failure := h3_server_failure(&s._h3); failure != nil && s._failure == nil {
				s._failure = failure
			}

			h3_server_destroy(&s._h3)
			s._h3_on = false
		} else {
			result = server_combine(result, step)
		}
	}

	if !sync.atomic_load(&s._draining) && !s._listening && !s._h3_on {
		server_drain(s)
	}

	if !sync.atomic_load(&s._draining) {
		return result
	}

	if s._stop != {} && !s._stragglers && deadline_expired(s._runtime, s._stop) {
		s._stragglers = true
		sync.lock(&s._mutex)
		for conn in s._connections {
			_ = cancel(s._runtime, &conn.task)
		}

		sync.unlock(&s._mutex)
	}

	sync.lock(&s._mutex)
	open := len(s._connections)
	sync.unlock(&s._mutex)
	if open == 0 && !s._h3_on {
		return server_codecs_step(s)
	}

	if s._stop != {} && !s._stragglers {
		if error := sleep_until_earlier(s._runtime, s._stop); error == nil {
			return .Yield
		}
	}

	return result
}

server_shutdown :: proc(s: ^Server, deadline: Deadline) {
	if s == nil || !any_thread_enter(&s._gate) {
		return
	}

	defer any_thread_leave(&s._gate)
	if s._self != s {
		return
	}

	if !sync.atomic_load(&s._shutdown) {
		sync.atomic_store(&s._stop_at, deadline.at)
		sync.atomic_store(&s._stop_epoch, deadline.epoch)
		sync.atomic_store(&s._shutdown, true)
	}

	_ = signal_wake(s._signal)
}

Any_Thread_Gate :: struct {
	callers: int,
	closed:  bool,
}

any_thread_enter :: proc(g: ^Any_Thread_Gate) -> bool {
	sync.atomic_add(&g.callers, 1)
	if sync.atomic_load(&g.closed) {
		sync.atomic_sub(&g.callers, 1)
		return false
	}

	return true
}

any_thread_leave :: proc(g: ^Any_Thread_Gate) {
	sync.atomic_sub(&g.callers, 1)
}

any_thread_close :: proc(g: ^Any_Thread_Gate) {
	sync.atomic_store(&g.closed, true)
	for sync.atomic_load(&g.callers) > 0 {
		sync.cpu_relax()
	}
}

any_thread_zero :: proc(record: rawptr, gate_offset: uintptr) {
	mem.zero(record, int(gate_offset))
}

server_cancel :: proc(s: ^Server) -> Resume_Result {
	if !server_valid(s) {
		return .Done
	}

	if !owner_resume(s._task, "server_cancel") {
		return .Done
	}

	if !s._cancelled {
		s._cancelled = true
		if s._listening {
			_ = close(s._listener)
			s._listening = false
		}

		server_close_parked(s)
	}

	if s._h3_on && h3_server_cancel(&s._h3) == .Done {
		h3_server_destroy(&s._h3)
		s._h3_on = false
	}

	sync.lock(&s._mutex)
	for conn in s._connections {
		_ = cancel(s._runtime, &conn.task)
	}

	open := len(s._connections)
	sync.unlock(&s._mutex)

	if open > 0 || s._h3_on {
		return .Waiting
	}

	return server_codecs_step(s)
}

SERVER_CODING_POLL :: 10 * time.Millisecond

server_codecs_step :: proc(s: ^Server) -> Resume_Result {
	if !coding_limit_busy(&s._coding) {
		return .Done
	}

	if s._codecs_since == {} {
		s._codecs_since = time.tick_now()
	}

	when ODIN_TEST {
		waited := time.tick_since(s._codecs_since)
		assert(waited < SERVER_CLOSE_TIMEOUT, "a counted codec or lease outlives its server")
	}

	if error := sleep_until(s._runtime, deadline_after(s._runtime, SERVER_CODING_POLL));
	   error == .Pending {
		return .Waiting
	}

	return .Yield
}

server_destroy :: proc(s: ^Server) {
	if s == nil || s._self != s {
		return
	}

	if !owner_or_idle(s._task, "server_destroy") {
		return
	}

	when ODIN_TEST {
		assert(!coding_limit_busy(&s._coding), "a codec outlives its server")
	}

	server_release(s)
}

server_port :: proc(s: ^Server) -> int {
	if !server_valid(s) {
		return 0
	}

	return s._port
}

server_quic_port :: proc(s: ^Server) -> int {
	if !server_valid(s) {
		return 0
	}

	return s._quic_port
}

server_h3_stats :: proc(s: ^Server) -> H3_Server_Stats {
	if s == nil || !any_thread_enter(&s._gate) {
		return {}
	}

	defer any_thread_leave(&s._gate)
	if s._self != s {
		return {}
	}

	stats := h3_server_stats(&s._h3)
	stats.receive_buffer_wanted = s._h3_stats.receive_buffer_wanted
	stats.receive_buffer_granted = s._h3_stats.receive_buffer_granted

	return stats
}

request_protocol :: proc(r: ^Server_Request) -> Protocol {
	if r == nil {
		return .HTTP1
	}

	switch _ in r._via {
	case Server_H1:
		return .HTTP1
	case Server_H2:
		return .HTTP2
	case Server_H3:
		return .HTTP3
	}

	return .HTTP1
}

request_method :: proc(r: ^Server_Request) -> HTTP_Method {
	text := request_method_text(r)

	if text == "" {
		return .Unknown
	}

	method, parsed := http_api.method_parse(text)
	assert(parsed == nil)
	return method
}

request_method_text :: proc(r: ^Server_Request) -> string {
	if r == nil {
		return ""
	}

	switch via in r._via {
	case Server_H1:
		return via.request.method
	case Server_H2:
		return via.request.method
	case Server_H3:
		return via.request.method
	}

	return ""
}

request_scheme :: proc(r: ^Server_Request) -> string {
	if r == nil {
		return ""
	}

	switch via in r._via {
	case Server_H1:
		return via.request.scheme
	case Server_H2:
		return via.request.scheme
	case Server_H3:
		return via.request.scheme
	}

	return ""
}

request_authority :: proc(r: ^Server_Request) -> string {
	if r == nil {
		return ""
	}

	switch via in r._via {
	case Server_H1:
		return via.request.authority
	case Server_H2:
		return via.request.authority
	case Server_H3:
		return via.request.authority
	}

	return ""
}

request_path :: proc(r: ^Server_Request) -> string {
	if r == nil {
		return ""
	}

	switch via in r._via {
	case Server_H1:
		return via.request.path
	case Server_H2:
		return via.request.path
	case Server_H3:
		return via.request.path
	}

	return ""
}

request_received :: proc(r: ^Server_Request, body: []u8) -> HTTP_Received_Request {
	if r == nil {
		return {}
	}

	text := request_method_text(r)
	method, parsed := http_api.method_parse(text)
	assert(parsed == nil)
	path := request_path(r)
	query := ""

	if separator := strings.index_byte(path, '?'); separator >= 0 {
		path, query = path[:separator], path[separator + 1:]
	}

	return {
		method = method,
		method_text = text,
		path = path,
		query = query,
		authority = request_authority(r),
		headers = server_request_headers(r),
		trailers = request_trailers(r),
		body = body,
	}
}

request_upgrade :: proc(r: ^Server_Request) -> string {
	if r == nil {
		return ""
	}

	switch via in r._via {
	case Server_H1:
		return via.request.upgrade
	case Server_H2:
		return via.request.protocol
	case Server_H3:
		return via.request.protocol
	}

	return ""
}

request_content_length :: proc(r: ^Server_Request) -> i64 {
	if r == nil {
		return -1
	}

	switch via in r._via {
	case Server_H1:
		return via.request.content_length
	case Server_H2:
		return via.request.content_length
	case Server_H3:
		return via.request.content_length
	}

	return -1
}

request_peer_identity :: proc(r: ^Server_Request) -> Peer_Identity {
	if r == nil {
		return {}
	}

	if via, h3 := r._via.(Server_H3); h3 {
		return via.request.peer_identity
	}

	return r._peer
}

request_header :: proc(r: ^Server_Request, name: string) -> (string, bool) {
	for header in server_request_headers(r) {
		if http_api.ascii_equal_fold(header.name, name) {
			return header.value, true
		}
	}

	return "", false
}

request_headers_next :: proc(r: ^Server_Request, iter: ^int) -> (HTTP_Header, bool) {
	headers := server_request_headers(r)

	if iter == nil || iter^ < 0 || iter^ >= len(headers) {
		return {}, false
	}

	header := headers[iter^]
	iter^ += 1

	return header, true
}

request_trailers :: proc(r: ^Server_Request) -> []HTTP_Header {
	if r == nil {
		return nil
	}

	switch via in r._via {
	case Server_H1:
		return nil
	case Server_H2:
		return via.request.trailers
	case Server_H3:
		return h3_request_trailers(via.listener, via.request.id)
	}

	return nil
}

request_body_read :: proc(r: ^Server_Request, buffer: []u8) -> (int, Error) {
	if r == nil {
		return 0, .Not_Initialized
	}

	switch via in r._via {
	case Server_H1:
		if r._closed {
			return 0, server_h1_closed(r)
		}

		return h1_request_read(via.connection, buffer)
	case Server_H2:
		return h2_request_read(via.server, via.request.id, buffer)
	case Server_H3:
		return h3_request_read(via.listener, via.request.id, buffer)
	}

	return 0, .Not_Initialized
}

request_allocator :: proc(r: ^Server_Request) -> mem.Allocator {
	if r == nil {
		return {}
	}

	switch via in r._via {
	case Server_H1:
		return h1_request_allocator(via.connection)
	case Server_H2:
		return via.request.allocator
	case Server_H3:
		return via.request.allocator
	}

	return {}
}

request_storage_allocator :: proc(r: ^Server_Request) -> mem.Allocator {
	if r == nil {
		return {}
	}

	switch via in r._via {
	case Server_H1:
		return h1_request_storage_allocator(via.connection)
	case Server_H2:
		return via.request.allocator
	case Server_H3:
		return via.request.allocator
	}

	return {}
}

request_coding_limit :: proc(r: ^Server_Request) -> ^Coding_Limit {
	if r == nil || r._server == nil || r._server._config.max_encoders == SERVER_ENCODERS_OFF {
		return nil
	}

	return &r._server._coding
}

request_closed :: proc(r: ^Server_Request) -> bool {
	if r == nil {
		return true
	}

	switch via in r._via {
	case Server_H1:
		return r._closed
	case Server_H2:
		return via.request.closed
	case Server_H3:
		return via.request.closed
	}

	return true
}

request_failure :: proc(r: ^Server_Request) -> Error {
	if r == nil || !request_reset(r) {
		return {}
	}

	switch via in r._via {
	case Server_H1:
		return server_h1_closed(r)
	case Server_H2:
		st, error := h2_server_stream(via.server, via.request.id)

		if error != nil {
			return error
		}

		return h2_server_closed(st)
	case Server_H3:
		rec, error := h3_record_get(via.listener, via.request.id)

		if error != nil {
			return error
		}

		return h3_record_closed_error(rec)
	}

	return {}
}

server_h1_closed :: proc(r: ^Server_Request) -> Error {
	if r._reset && r._reason != nil {
		return r._reason
	}

	return .Handle_Closed
}

request_reset :: proc(r: ^Server_Request) -> bool {
	if r == nil {
		return false
	}

	switch via in r._via {
	case Server_H1:
		return r._reset
	case Server_H2:
		return via.request.reset
	case Server_H3:
		return via.request.reset
	}

	return false
}

request_body_min_rate :: proc(r: ^Server_Request, rate: int) -> Error {
	if r == nil {
		return .Not_Initialized
	}

	switch via in r._via {
	case Server_H1:
		if r._closed {
			return server_h1_closed(r)
		}

		return h1_request_body_min_rate(via.connection, rate)
	case Server_H2:
		return h2_request_body_min_rate(via.server, via.request.id, rate)
	case Server_H3:
		return h3_request_body_min_rate(via.listener, via.request.id, rate)
	}

	return .Not_Initialized
}

response_min_rate :: proc(w: ^Server_Response, rate: int) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	r := &w._request

	switch via in r._via {
	case Server_H1:
		if r._closed {
			return server_h1_closed(r)
		}

		return h1_response_min_rate(via.connection, rate)
	case Server_H2:
		return h2_response_min_rate(via.server, via.request.id, rate)
	case Server_H3:
		return h3_response_min_rate(via.listener, via.request.id, rate)
	}

	return .Not_Initialized
}

response_deadline :: proc(w: ^Server_Response, deadline: Deadline) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	r := &w._request

	switch via in r._via {
	case Server_H1:
		if r._closed {
			return server_h1_closed(r)
		}

		return h1_response_deadline(via.connection, deadline)
	case Server_H2:
		return h2_response_deadline(via.server, via.request.id, deadline)
	case Server_H3:
		return {}
	}

	return .Not_Initialized
}

request_defer :: proc(r: ^Server_Request) -> (Deferred_Producer, Error) {
	if r == nil {
		return {}, .Not_Initialized
	}

	switch via in r._via {
	case Server_H1:
		conn := r._owner

		if error := task_check(&conn.task); error != nil {
			return {}, error
		}

		if r._closed {
			return {}, server_h1_closed(r)
		}

		if !conn.deferred_begun {
			if begun := deferred_begin(&conn.deferred, conn.server._runtime, &conn.task);
			   begun != nil {
				return {}, begun
			}

			conn.deferred_begun = true
		}

		return deferred_producer(&conn.deferred)
	case Server_H2:
		return h2_request_defer(via.server, via.request.id)
	case Server_H3:
		return h3_request_defer(via.listener, via.request.id)
	}

	return {}, .Not_Initialized
}

response_exchange_init :: proc(
	w: ^Server_Response,
	x: ^Exchange_Body,
	config: Exchange_Config = {},
) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	if x == nil {
		return General_Error.Invalid_Config
	}

	r := &w._request
	method := HTTP_Method.HEAD if request_method_text(r) == "HEAD" else .GET

	return server_exchange_error(exchange_init(x, method, config, request_storage_allocator(r)))
}

server_exchange_error :: proc(error: Error) -> Error {
	#partial switch cause in error {
	case Budget_Scope_Error:
		#partial switch cause {
		case .Invalid_Config, .Invalid_Handle, .Foreign_Root:
			return General_Error.Invalid_Config
		}

		return .Capacity
	case HTTP_Error:
		return General_Error.Invalid_Config
	}

	return error
}

response_send :: proc(w: ^Server_Response, x: ^Exchange_Body) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	if x == nil {
		return General_Error.Invalid_Config
	}

	r := &w._request

	switch via in r._via {
	case Server_H1:
		if r._closed {
			return server_h1_closed(r)
		}

		if error := h1_respond(via.connection, x); error != nil {
			return error
		}

		r._exchange = x
		r._answered = true
		return {}
	case Server_H2:
		error := h2_respond(via.server, via.request.id, x)
		r._answered = r._answered || error == nil
		return error
	case Server_H3:
		error := h3_respond(via.listener, via.request.id, x)
		r._answered = r._answered || error == nil
		return error
	}

	return .Not_Initialized
}

response_bytes :: proc(
	w: ^Server_Response,
	status: HTTP_Status,
	body: []u8,
	headers: []HTTP_Header = nil,
) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	r := &w._request

	if r._via == nil {
		return .Not_Initialized
	}

	if r._owned || r._answered || r._exchange != nil {
		return .Wrong_Phase
	}

	if request_closed(r) {
		return request_failure(r) if request_reset(r) else .Handle_Closed
	}

	if via, h1 := r._via.(Server_H1); h1 {
		fitted, error := h1_respond_bytes(via.connection, status, headers, body)

		if error != nil {
			return error
		}

		if fitted {
			r._answered, r._inline = true, true
			return {}
		}
	}

	if via, h2 := r._via.(Server_H2); h2 {
		fitted, error := h2_respond_bytes(via.server, via.request.id, status, body, headers)

		if error != nil {
			return error
		}

		if fitted {
			r._answered, r._inline = true, true
			return {}
		}
	}

	if via, h3 := r._via.(Server_H3); h3 {
		if error := h3_respond_bytes(via.listener, via.request.id, status, body, headers);
		   error != nil {
			return error
		}

		r._answered, r._inline = true, true
		return {}
	}

	config: Exchange_Config
	if len(body) > 0 {
		config.chunk_capacity = 1
		config.max_retained_bytes = len(body)
		config.max_response_body_bytes = i64(len(body))
	}

	x := &r._answer

	if error := response_exchange_init(w, x, config); error != nil {
		return error
	}

	if error := server_answer_fill(r, x, status, body, headers); error != nil {
		exchange_destroy(x)
		return error
	}

	if error := response_send(w, x); error != nil {
		exchange_destroy(x)
		return error
	}

	r._owned = true

	return {}
}

response_text :: proc(
	w: ^Server_Response,
	status: HTTP_Status,
	text: string,
	headers: []HTTP_Header = nil,
) -> Error {
	return response_bytes(w, status, transmute([]u8)text, headers)
}

server_answer_fill :: proc(
	r: ^Server_Request,
	x: ^Exchange_Body,
	status: HTTP_Status,
	body: []u8,
	headers: []HTTP_Header,
) -> Error {
	head := HTTP_Response_Head {
		status         = status,
		headers        = headers,
		content_length = i64(len(body)),
	}

	if error := exchange_respond(x, head); error != nil {
		return server_exchange_error(error)
	}

	method := "HEAD" if request_method_text(r) == "HEAD" else "GET"

	if len(body) > 0 && http_api.response_body_allowed(status, method) {
		allocator := request_storage_allocator(r)
		storage, allocation := budget.allocate_pinned(allocator, len(body))

		if allocation != nil {
			return budget_allocator_failure(allocation)
		}

		copy(storage, body)
		chunk, taken := owned_api.take_slice(&storage, allocator)

		if taken != nil {
			mem.free_bytes(storage, allocator)
			return internal_fault()
		}

		if submitted := exchange_submit(x, &chunk); submitted != .Accepted {
			owned_api.destroy(&chunk)
			if submitted == .Budget_Rejected {
				return .Capacity
			}

			return internal_fault()
		}
	}

	if error := exchange_finish(x); error != nil {
		return server_exchange_error(error)
	}

	return {}
}

response_trailers :: proc(w: ^Server_Response, trailers: []HTTP_Header) -> Error {
	if w == nil {
		return .Not_Initialized
	}

	r := &w._request

	if via, h2 := r._via.(Server_H2); h2 {
		return h2_respond_trailers(via.server, via.request.id, trailers)
	}

	if r._via == nil {
		return .Not_Initialized
	}

	return .Unsupported_Operation
}

ws_accept :: proc(
	r: ^Server_Request,
	w: ^Server_Response,
	policy: WS_Accept_Policy,
	out: ^WS_Session,
	config: WS_Session_Config,
) -> Error {
	if r == nil || w == nil || out == nil || r != &w._request || config.events.on_message == nil {
		return General_Error.Invalid_Config
	}

	if _, h1 := r._via.(Server_H1); h1 && r._owner != nil {
		if error := task_check(&r._owner.task); error != nil {
			return error
		}
	}

	if request_closed(r) {
		return request_failure(r) if request_reset(r) else .Handle_Closed
	}

	session := config

	if r._server != nil {
		session._slots = server_ws_slots(r._server)
		if session._slots == nil {
			return .Capacity
		}
	}

	refusal: WS_Refusal
	error: Error
	switch via in r._via {
	case Server_H1:
		refusal, error = ws_accept_h1(via.connection, via.request, policy, out, session)
		if error == nil && refusal.status == .None {
			r._ws = out
			out._end_copy = &r._ws_end
		}
	case Server_H2:
		refusal, error = ws_accept_h2(via.server, via.request, policy, out, session)
	case Server_H3:
		refusal, error = ws_accept_h3(via.listener, via.request, policy, out, session)
	case:
		return .Not_Initialized
	}

	if error == nil && refusal.status == .None {
		r._ws = out
		out._owner_ref = &r._ws
	}

	if error != nil || refusal.status == .None {
		return error
	}

	if answered := server_ws_refuse(w, refusal); answered != nil {
		return answered
	}

	return .Policy_Refused
}

server_ws_refuse :: proc(w: ^Server_Response, answer: WS_Refusal) -> Error {
	refusal := answer
	r := &w._request
	x := &r._answer

	if initialised := response_exchange_init(w, x); initialised != nil {
		return initialised
	}

	head := HTTP_Response_Head {
		status         = refusal.status,
		headers        = refusal.headers[:refusal.header_count],
		content_length = 0,
	}

	if exchange_respond(x, head) != nil || exchange_finish(x) != nil {
		exchange_destroy(x)
		return internal_fault()
	}

	if error := response_send(w, x); error != nil {
		exchange_destroy(x)
		return error
	}

	r._owned = true

	return {}
}

server_valid :: proc(s: ^Server) -> bool {
	return s != nil && s._self == s
}

server_config_resolve :: proc(r: ^Runtime, config: Server_Config) -> (Server_Config, bool) {
	result := config

	if result.protocols == {} {
		result.protocols = { .HTTP1, .HTTP2 }
	}

	if result.backlog == 0 {
		result.backlog = SERVER_DEFAULT_BACKLOG
	}

	if result.max_handshakes == 0 {
		result.max_handshakes = SERVER_DEFAULT_HANDSHAKES
	}

	if result.min_handshake_timeout == 0 {
		result.min_handshake_timeout = SERVER_DEFAULT_MIN_HANDSHAKE_TIMEOUT
	}

	if result.max_encoders == 0 {
		result.max_encoders = CODING_DEFAULT_MAX_ENCODERS
	}

	if result.max_connections == 0 && r != nil {
		result.max_connections = capacity(r).tasks
	}

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	_, secure := result.tls.?

	if .HTTP3 in result.protocols && !secure {
		return result, false
	}

	if secure && len(result.tls.?.certificates) == 0 && result.tls.?.get_certificate == nil {
		return result, false
	}

	if result.memory_limit < 0 || result.max_connection_duration < 0 {
		return result, false
	}

	if result.request_bytes < 0 || result.request_bytes > H1_MAX_REQUEST_BYTES {
		return result, false
	}

	result.request_bytes = server_request_bytes(result.request_bytes)
	if result.request_bytes == 0 {
		result.request_bytes = SERVER_DEFAULT_REQUEST_BYTES
	}

	if .HTTP3 in result.protocols &&
	   result.request_bytes < h3_record_request_bytes(result.http3) {
		return result, false
	}

	if .HTTP3 in result.protocols && !h3_credit_valid(result.http3) {
		return result, false
	}

	if result.max_handshakes < 0 && result.max_handshakes != SERVER_HANDSHAKES_OFF {
		return result, false
	}

	if result.min_handshake_timeout < 0 {
		return result, false
	}

	if result.max_encoders < 0 && result.max_encoders != SERVER_ENCODERS_OFF {
		return result, false
	}

	if result.record_wait_timeout == 0 {
		result.record_wait_timeout = SERVER_DEFAULT_RECORD_WAIT_TIMEOUT
	}

	if result.record_wait_timeout < 0 {
		return result, false
	}

	if result.record_min_rate == 0 {
		result.record_min_rate = SERVER_DEFAULT_RECORD_MIN_RATE
	}

	if result.record_min_rate < 0 {
		return result, false
	}

	if result.record_wait_shed == 0 {
		result.record_wait_shed = SERVER_RECORD_WAIT_SHED
	}

	if result.record_wait_shed < 0 {
		return result, false
	}

	if result.http1.max_connection_duration == 0 {
		result.http1.max_connection_duration = result.max_connection_duration
	}

	if result.http2.max_connection_duration == 0 {
		result.http2.max_connection_duration = result.max_connection_duration
	}

	if result.http3.max_connection_duration == 0 {
		result.http3.max_connection_duration = result.max_connection_duration
	}

	if h3_credit_unset(result.http3) {
		result.http3.resident_window_bytes = H3_DEFAULT_RESIDENT_WINDOW_BYTES
		result.http3.resident_request_streams = min(
			H3_DEFAULT_RESIDENT_REQUEST_STREAMS,
			h3_request_streams(result.http3),
		)
		result.http3.resident_uni_streams = H3_DEFAULT_RESIDENT_UNI_STREAMS
		result.http3.max_window_bytes = H3_DEFAULT_MAX_WINDOW_BYTES
	}

	if result.backlog < 0 { return result, false }
	if result.backlog >= int(max(i32)) { return result, false }
	if result.max_connections < 0 { return result, false }

	limits, limits_valid := ws_session_config_resolve(result.websocket_limits)

	if !limits_valid { return result, false }

	result.websocket_limits = limits
	if result.max_connections_per_address < 0 { return result, false }

	if result.quic_port < 0 { return result, false }
	if result.quic_port > 65535 { return result, false }
	if result.endpoint.port < 0 { return result, false }
	if result.endpoint.port > 65535 { return result, false }

	if budget.managed(config.http1.scope) { return result, false }
	if config.http1.connection_limits != {} { return result, false }
	if budget.managed(config.http2.scope) { return result, false }
	if config.http2.connection_limits != {} { return result, false }
	if config.http1.request_bytes != 0 { return result, false }
	if config.http3.endpoint.address != nil { return result, false }
	if config.http3.endpoint.port != 0 { return result, false }

	if tls, configured := config.tls.?; configured && (tls.next_protos != nil || tls.require_alpn) {
		return result, false
	}

	if config.http3.handshake_admit != nil { return result, false }
	if config.http3.handshake_release != nil { return result, false }
	if config.http3.handshake_limit != nil { return result, false }
	if config.http3.handshake_pressed != nil { return result, false }
	if config.http3.handshake_user != nil { return result, false }
	if config.http3.request_pools != nil { return result, false }
	if config.http3.record_blocks != nil { return result, false }

	if result.websocket {
		result.http2.enable_connect_protocol = true
		result.http3.enable_connect_protocol = true
	}

	if result.no_continue {
		result.http1.no_continue = true
		result.http2.no_continue = true
		result.http3.no_continue = true
	}

	result.http1.scope = result.scope
	result.http1.connection_limits = result.connection_limits
	result.http1.request_bytes = result.request_bytes
	if result.http1.allocator.procedure == nil {
		result.http1.allocator = result.allocator
	}

	return result, true
}

server_alpn :: proc(protocols: bit_set[Protocol]) -> (alpn: [2]string, count: int) {
	if .HTTP2 in protocols {
		alpn[count] = ALPN_H2
		count += 1
	}

	if .HTTP1 in protocols {
		alpn[count] = ALPN_HTTP1
		count += 1
	}

	return
}

server_choose :: proc(protocols: bit_set[Protocol], secure: bool, negotiated: string) -> Protocol {
	if !secure {
		return .HTTP2 if protocols & { .HTTP1, .HTTP2 } == { .HTTP2 } else .HTTP1
	}

	switch negotiated {
	case ALPN_H2:
		return .HTTP2
	case ALPN_HTTP1:
		return .HTTP1
	}

	return .HTTP1 if .HTTP1 in protocols else .HTTP2
}

server_accept_action :: proc(error: Error, accepted: bool) -> Server_Accept_Action {
	if !is_network_error(error) {
		return .Fatal
	}

	cause, _ := error.(net.Accept_Error)

	#partial switch cause {
	case .Invalid_Argument, .Not_Listening:
		return .Fatal
	case .Unsupported_Socket:
		return .Retry if accepted else .Fatal
	case .Aborted, .Network_Unreachable:
		return .Retry
	}

	return .Backoff
}

server_accept :: proc(s: ^Server) -> Resume_Result {
	if s._retry != {} {
		if !deadline_expired(s._runtime, s._retry) {
			if sleep_until_earlier(s._runtime, s._retry) == .Pending {
				return .Waiting
			}
		}

		s._retry = {}
	}

	for _ in 0 ..< SERVER_ACCEPT_BATCH {
		if s._parked_on {
			if server_admit(s, s._parked) {
				return server_accept_hold(s)
			}

			s._parked_on = false
		}

		if !server_handshake_room(s) {
			return server_accept_hold(s)
		}

		if !server_accept_slot(s) {
			return .Waiting
		}

		socket, error := accept(s._listener)

		switch error {
		case nil:
			s._accepted = true
			if server_admit(s, socket) {
				s._parked = socket
				s._parked_on = true

				return server_accept_hold(s)
			}

			continue
		case .Pending:
			return .Waiting
		case .Host_Cancelled, .Handle_Closed:
			s._listening = false
			server_close_parked(s)
			return .Yield
		}

		switch server_accept_action(error_from_runtime(error), s._accepted) {
		case .Fatal:
			_ = close(s._listener)
			s._listening = false
			server_close_parked(s)
			if s._failure == nil {
				s._failure = error_from_runtime(error)
			}

			return .Yield
		case .Retry:
			continue
		case .Backoff:
			s._retry = deadline_after(s._runtime, SERVER_ACCEPT_RETRY)
			if sleep_until_earlier(s._runtime, s._retry) == .Pending {
				return .Waiting
			}

			return .Yield
		}
	}

	return .Yield
}

server_accept_hold :: proc(s: ^Server) -> Resume_Result {
	again := deadline_after(s._runtime, SERVER_ACCEPT_RETRY)

	if sleep_until_earlier(s._runtime, again) == .Pending {
		return .Waiting
	}

	return .Yield
}

server_accept_slot :: proc(s: ^Server) -> bool {
	pool := s._records_pools.connections

	if pool == nil {
		return true
	}

	waiter := &s._slot_waiter

	if budget.block_pool_reach(pool) > 0 || !budget.block_pool_wait(pool, waiter, 1) {
		budget.block_pool_wait_end(pool, waiter)
		return true
	}

	return false
}

server_accept_slot_wake :: proc(user: rawptr) -> bool {
	s := cast(^Server)user

	return signal_wake(s._signal)
}

server_close_parked :: proc(s: ^Server) {
	if s._records_pools.connections != nil {
		budget.block_pool_wait_end(s._records_pools.connections, &s._slot_waiter)
	}

	if s._parked_on {
		net.close(s._parked)
		s._parked_on = false
	}
}

SERVER_SEND_BUFFER :: 512 * 1024

server_limit_send_buffer :: proc(socket: net.TCP_Socket) {
	_ = net.set_option(socket, .Send_Buffer_Size, SERVER_SEND_BUFFER)
}

SERVER_LOAD_H3_RETRY :: 91
SERVER_LOAD_H3_STOP :: 94
SERVER_LOAD_SHED :: 95
SERVER_LOAD_STOP :: 98
#assert(SERVER_LOAD_H3_RETRY < SERVER_LOAD_H3_STOP && SERVER_LOAD_H3_STOP < SERVER_LOAD_SHED)
#assert(SERVER_LOAD_SHED < SERVER_LOAD_STOP)
SERVER_LOAD_SHED_BATCH :: 2

server_accounted_bytes :: proc(s: ^Server) -> i64 {
	n := load_gauge_bytes(&s._gauge)

	if budget.managed(s._config.scope) {
		view, error := budget.snapshot(s._config.scope)

		if error == .None {
			n += i64(view.used.bytes)
		}
	}

	return n
}

server_committed_bytes :: proc(s: ^Server) -> i64 {
	waiting := s._region.reserved_bytes - s._region.prefaulted_bytes
	waiting -= budget.block_demand_held(&s._records_pools.connection.overflow.demand)
	waiting -= budget.block_demand_held(&s._h3_requests.connections.overflow.demand)
	assert(waiting >= 0)
	return server_accounted_bytes(s) + waiting
}

server_load_reached :: proc(used, limit: i64, percent: int) -> bool {
	if limit <= 0 || used <= 0 {
		return false
	}

	return used >= limit / 100 * i64(percent)
}

server_connection_idle :: proc(conn: ^Server_Connection) -> bool {
	switch conn.phase {
	case .Serve_H1:
		h := &conn.h1

		return h._self == h &&
			h._phase == .Head &&
			!conn.active &&
			h._used == 0 &&
			!sync.atomic_load(&h._shutdown)
	case .Serve_H2:
		h := conn.h2

		return h._self == h && !sync.atomic_load(&h._shutdown) && !h2_server_any_request(h)
	case .Begin, .Handshake, .Choose, .Serve_WS, .Close, .Abort, .Quiesce, .Finished:
	}

	return false
}

server_connection_shed :: proc(conn: ^Server_Connection) -> bool {
	if !sync.atomic_load(&conn.serving) {
		return false
	}

	switch conn.protocol {
	case .HTTP1:
		h1_server_shutdown(&conn.h1, {})
	case .HTTP2:
		h2_server_shutdown(conn.h2, {})
	case .HTTP3:
		return false
	}

	return true
}

server_connection_shedding :: proc(conn: ^Server_Connection) -> bool {
	switch conn.protocol {
	case .HTTP1:
		return sync.atomic_load(&conn.h1._shutdown)
	case .HTTP2:
		return conn.h2 != nil && sync.atomic_load(&conn.h2._shutdown)
	case .HTTP3:
	}

	return false
}

server_shed_idle :: proc(s: ^Server) -> int {
	shed := 0
	sync.lock(&s._mutex)

	for conn in s._connections {
		if shed >= SERVER_LOAD_SHED_BATCH {
			break
		}

		if !sync.atomic_load(&conn.idle) {
			continue
		}

		if server_connection_shedding(conn) {
			continue
		}

		if server_connection_shed(conn) {
			shed += 1
		}
	}

	sync.unlock(&s._mutex)
	return shed
}

server_load_admit :: proc(s: ^Server) -> bool {
	limit := s._config.memory_limit

	if limit <= 0 {
		return true
	}

	used := server_accounted_bytes(s)

	if server_load_reached(used, limit, SERVER_LOAD_SHED) {
		server_shed_idle(s)
	}

	return !server_load_reached(used, limit, SERVER_LOAD_STOP)
}

server_h3_handshake_admit :: proc(user: rawptr) -> QUIC_Handshake_Admission {
	s := cast(^Server)user
	assert(s != nil)
	used := server_committed_bytes(s)

	if server_load_reached(used, s._config.memory_limit, SERVER_LOAD_H3_STOP) {
		return .Refused
	}

	cap := s._config.max_handshakes

	if cap == SERVER_HANDSHAKES_OFF {
		return .Admitted
	}

	sync.lock(&s._mutex)
	now := rt.clock_tick()
	held := server_handshake_expire(s, now) > 0 && s._held
	verdict := QUIC_Handshake_Admission.Admitted

	if held {
		s._held = false
	}

	if s._handshakes < cap {
		s._handshakes += 1
	} else if victim := server_handshake_victim(s, now); victim != nil {
		server_handshake_evict(s, victim)
	} else {
		verdict = .Deferred
	}

	sync.unlock(&s._mutex)
	if held {
		_ = signal_wake(s._signal)
	}

	return verdict
}

server_h3_handshake_pressed :: proc(user: rawptr) -> bool {
	s := cast(^Server)user
	assert(s != nil)
	used := server_committed_bytes(s)

	if server_load_reached(used, s._config.memory_limit, SERVER_LOAD_H3_RETRY) {
		return true
	}

	cap := s._config.max_handshakes

	if cap == SERVER_HANDSHAKES_OFF {
		return false
	}

	sync.lock(&s._mutex)
	held := s._handshakes
	sync.unlock(&s._mutex)

	return held >= cap - held
}

server_h3_handshake_limit :: proc(user: rawptr, timeout: time.Duration) -> time.Duration {
	s := cast(^Server)user
	assert(s != nil)
	cap := s._config.max_handshakes

	if cap == SERVER_HANDSHAKES_OFF || timeout <= 0 {
		return timeout
	}

	sync.lock(&s._mutex)
	held := s._handshakes
	sync.unlock(&s._mutex)

	return server_handshake_timeout(timeout, s._config.min_handshake_timeout, held, cap)
}

server_h3_handshake_release :: proc(user: rawptr) {
	s := cast(^Server)user

	if s == nil || s._config.max_handshakes == SERVER_HANDSHAKES_OFF {
		return
	}

	sync.lock(&s._mutex)
	s._handshakes -= 1
	held := s._held
	s._held = false
	sync.unlock(&s._mutex)
	if held {
		_ = signal_wake(s._signal)
	}
}

server_record_wait_begun :: proc(user: rawptr, begins: bool) {
	conn := cast(^Server_Connection)user
	s := conn.server

	if !begins do return
	sync.atomic_add(&s._record_waits, 1)
	_ = signal_wake(conn.signal)
}

server_record_wait_admit :: proc(user: rawptr) -> bool {
	conn := cast(^Server_Connection)user
	s := conn.server
	records := &s._records.records
	units := records.count / TLS_UNIT_RECORDS
	queued := sync.atomic_load(&records.overflow.waiting)

	if queued < s._config.record_wait_shed * max(units, 1) {
		return true
	}

	sync.atomic_add(&s._record_wait_sheds, 1)

	if !conn._records.established {
		return false
	}

	shard := &records.pools[max(conn._records.worker, 1) - 1]

	return budget.block_pool_shed(shard, 1, server_record_wait_shed)
}

server_record_wait_shed :: proc(waiter: ^budget.Block_Waiter) {
	source := cast(^TLS_Record_Source)waiter.user
	error := cancel(source.runtime, source.task)
	task_ended := error == .Not_Registered
	assert(error == nil || task_ended)
}

server_record_evict_floor :: proc(s: ^Server, waiting: int) -> f64 {
	units := max(s._records.records.count / TLS_UNIT_RECORDS, 1)
	queued := min(waiting, s._config.record_wait_shed * units)

	return f64(s._config.record_min_rate) * (1 + f64(queued) / f64(units))
}

server_records_tend :: proc(s: ^Server) -> Resume_Result {
	if s._records.storage == nil {
		return .Waiting
	}

	records := &s._records.records
	waiting := sync.atomic_load(&records.overflow.waiting)

	for &pool in records.pools {
		if budget.block_pool_least(&pool) != max(u64) do waiting = max(waiting, 1)
	}

	if waiting == 0 {
		return .Waiting
	}

	tick := rt.clock_tick()
	next := time.tick_add(s._tend_last, SERVER_RECORD_TEND)

	if s._tend_last != {} && time.tick_diff(tick, next) > 0 {
		return server_records_tend_again(s, time.tick_diff(tick, next))
	}

	s._tend_last = tick
	now := i64(tick._nsec)
	quiet := i64(SERVER_RECORD_EVICT_QUIET)
	limit := i64(s._config.record_wait_timeout)
	rate := server_record_evict_floor(s, waiting)
	victims: [SERVER_RECORD_EVICT_BATCH]^Server_Connection
	least: [SERVER_RECORD_EVICT_BATCH]f64
	found := 0
	coming := sync.atomic_load(&records.overflow.spares) / TLS_UNIT_RECORDS
	want := min(max(waiting - coming, 0), SERVER_RECORD_EVICT_BATCH)
	sync.lock(&s._mutex)

	for conn in s._connections {
		if cancelled(&conn.task) {
			continue
		}

		if tls_record_wait_overdue(&conn._records, now, limit) {
			if cancel(s._runtime, &conn.task) == nil {
				sync.atomic_add(&s._record_wait_cuts, 1)
			}

			continue
		}

		at := sync.atomic_load(&conn.unit_parked_at)

		if at == 0 || want == 0 {
			continue
		}

		total := sync.atomic_load(&conn.unit_parked_for) + max(now - at, 0)
		moved := sync.atomic_load(&conn.unit_moved)

		if total < quiet || f64(moved) >= rate * f64(total) / f64(time.Second) {
			continue
		}

		if state, error := task_state(s._runtime, &conn.task); error != nil || state != .Waiting {
			continue
		}

		progress := f64(moved) * f64(time.Second) / f64(total)
		at_index := found

		if found < want {
			found += 1
		} else if progress < least[want - 1] {
			at_index = want - 1
		} else {
			continue
		}

		for at_index > 0 && least[at_index - 1] > progress {
			victims[at_index], least[at_index] = victims[at_index - 1], least[at_index - 1]
			at_index -= 1
		}

		victims[at_index], least[at_index] = conn, progress
	}

	for victim in victims[:found] {
		if cancel(s._runtime, &victim.task) == nil {
			sync.atomic_add(&s._record_evictions, 1)
		}
	}

	sync.unlock(&s._mutex)

	return server_records_tend_again(s, SERVER_RECORD_TEND)
}

server_records_tend_again :: proc(s: ^Server, after: time.Duration) -> Resume_Result {
	error := sleep_until_earlier(s._runtime, deadline_after(s._runtime, after))

	if error == .Pending {
		return .Waiting
	}

	assert(error == nil, "the accept task sleeps on its own runtime")

	return .Yield
}

server_handshake_room :: proc(s: ^Server) -> bool {
	_, secure := s._config.tls.?
	cap := s._config.max_handshakes

	if !secure || cap == SERVER_HANDSHAKES_OFF {
		return true
	}

	sync.lock(&s._mutex)
	defer sync.unlock(&s._mutex)
	now := rt.clock_tick()
	_ = server_handshake_expire(s, now)
	if s._handshakes < cap || server_handshake_victim(s, now) != nil {
		s._held = false

		return true
	}

	s._held = true

	return false
}

server_handshake_release :: proc(conn: ^Server_Connection) {
	if conn == nil {
		return
	}

	s := conn.server
	held := false
	sync.lock(&s._mutex)
	if conn.handshake {
		conn.handshake = false
		s._handshakes -= 1
		held = s._held
		s._held = false
	}

	sync.unlock(&s._mutex)
	if held && conn.signal != {} {
		_ = signal_wake(conn.signal)
	}
}

server_handshake_victim :: proc(s: ^Server, now: time.Tick) -> ^Server_Connection {
	victim: ^Server_Connection

	for conn in s._connections {
		if !conn.handshake || !conn.waited || sync.atomic_load(&conn.hello) {
			continue
		}

		if time.tick_diff(conn.waited_since, now) < SERVER_HANDSHAKE_EVICT_QUIET {
			continue
		}

		if state, error := task_state(s._runtime, &conn.task); error != nil || state != .Waiting {
			continue
		}

		if victim == nil || time.tick_diff(conn.waited_since, victim.waited_since) > 0 {
			victim = conn
		}
	}

	return victim
}

server_handshake_waits :: proc(conn: ^Server_Connection, on_client: bool, now: time.Tick) {
	s := conn.server
	sync.lock(&s._mutex)
	if !conn.waited && !sync.atomic_load(&conn.hello) {
		conn.waited = true
		conn.waited_since = now
	}

	if on_client && !conn.awaiting {
		conn.awaiting = true
		conn.awaiting_since = now
	}

	sync.unlock(&s._mutex)
}

server_handshake_runs :: proc(conn: ^Server_Connection, now: time.Tick) {
	if !conn.awaiting {
		return
	}

	s := conn.server
	sync.lock(&s._mutex)
	conn.awaited += max(time.tick_diff(conn.awaiting_since, now), 0)
	conn.awaiting = false
	sync.unlock(&s._mutex)
}

server_handshake_awaits_client :: proc(conn: ^Server_Connection) -> bool {
	tls := conn.stream._tls

	return tls != nil && tls_api.server_async_awaits_peer(tls.server)
}

server_handshake_evict :: proc(s: ^Server, victim: ^Server_Connection) {
	victim.handshake = false
	_ = cancel(s._runtime, &victim.task)
}

server_handshake_quiet :: proc(cap: int) -> int {
	assert(cap > 0)

	return cap / 100 * SERVER_HANDSHAKE_SCALE_FROM + cap % 100 * SERVER_HANDSHAKE_SCALE_FROM / 100
}

server_handshake_timeout :: proc(full, least: time.Duration, held, cap: int) -> time.Duration {
	assert(cap > 0)
	assert(held >= 0)
	assert(full > 0)
	assert(least >= 0)
	quiet := server_handshake_quiet(cap)
	assert(quiet < cap)

	if least >= full || held <= quiet {
		return full
	}

	if held >= cap {
		return least
	}

	step := (full - least) / time.Duration(cap - quiet)
	scaled := least + step * time.Duration(cap - held)
	assert(scaled >= least)
	assert(scaled < full)

	return scaled
}

server_handshake_full_timeout :: proc(s: ^Server) -> time.Duration {
	accept, _ := s._config.tls.?

	return accept_default(accept.handshake_timeout, ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT)
}

server_handshake_expire :: proc(s: ^Server, now: time.Tick) -> (cut: int) {
	cap := s._config.max_handshakes
	assert(cap > 0)
	full, least := server_handshake_full_timeout(s), s._config.min_handshake_timeout

	if least >= full || s._handshakes <= server_handshake_quiet(cap) {
		return 0
	}

	if time.tick_diff(s._handshake_swept, now) < SERVER_HANDSHAKE_SWEEP {
		return 0
	}

	s._handshake_swept = now
	limit := server_handshake_timeout(full, least, s._handshakes, cap)

	for conn in s._connections {
		if !conn.handshake || !conn.awaiting {
			continue
		}

		if conn.awaited + time.tick_diff(conn.awaiting_since, now) < limit {
			continue
		}

		if state, error := task_state(s._runtime, &conn.task); error != nil || state != .Waiting {
			continue
		}

		if cancel(s._runtime, &conn.task) != nil {
			continue
		}

		conn.handshake = false
		s._handshakes -= 1
		cut += 1
	}

	assert(s._handshakes >= 0)
	sync.atomic_add(&s._handshake_cuts, cut)

	return cut
}

server_address_count :: proc(s: ^Server, peer: net.Address) -> int {
	key := rt.address_limit_key(peer)
	same := 0

	for conn in s._connections {
		if rt.address_limit_key(conn.peer) == key {
			same += 1
		}
	}

	return same
}

server_admit :: proc(s: ^Server, socket: net.TCP_Socket) -> (held: bool) {
	per_address := s._config.max_connections_per_address
	peer: net.Address
	if per_address > 0 {
		endpoint, error := net.peer_endpoint(socket)

		if error != nil || endpoint.address == nil {
			net.close(socket)
			return
		}

		peer = endpoint.address
	}

	if !server_load_admit(s) {
		net.close(socket)
		return
	}

	_, secure := s._config.tls.?
	cap := s._config.max_handshakes
	sync.lock(&s._mutex)
	full := len(s._connections) >= s._max

	if !full && peer != nil {
		full = server_address_count(s, peer) >= per_address
	}

	handshake := false

	if !full && secure && cap != SERVER_HANDSHAKES_OFF {
		now := rt.clock_tick()
		_ = server_handshake_expire(s, now)
		if s._handshakes >= cap {
			if victim := server_handshake_victim(s, now); victim != nil {
				server_handshake_evict(s, victim)
				handshake = true
			} else {
				s._held = true
				held = true
			}

		} else {
			s._handshakes += 1
			handshake = true
		}
	}

	sync.unlock(&s._mutex)
	if held {
		return true
	}

	if full {
		net.close(socket)
		return
	}

	conn, allocation := server_connection_take(s)

	if allocation != nil {
		if handshake {
			sync.lock(&s._mutex)
			s._handshakes -= 1
			sync.unlock(&s._mutex)
		}

		net.close(socket)
		return
	}

	conn.handshake = handshake
	conn.server = s
	conn.peer = peer
	conn.task = {
		data      = conn,
		resume    = server_connection_resume,
		on_cancel = server_connection_cancel,
		on_done   = server_connection_done,
	}

	retained, retain_error := signal_retain(s._signal)

	if retain_error != nil {
		net.close(socket)
		server_handshake_release(conn)
		server_connection_give(s, conn)
		return
	}

	conn.signal = retained
	if register(s._runtime, &conn.task) != nil {
		net.close(socket)
		signal_release(&conn.signal)
		server_handshake_release(conn)
		server_connection_give(s, conn)
		return
	}

	server_limit_send_buffer(socket)
	adopted, error := adopt(s._runtime, &conn.task, socket)

	if error != nil {
		_ = unregister(s._runtime, &conn.task)
		signal_release(&conn.signal)
		server_handshake_release(conn)
		server_connection_give(s, conn)
		return
	}

	conn.socket = adopted
	sync.lock(&s._mutex)
	_, appended := append(&s._connections, conn)
	sync.unlock(&s._mutex)
	if appended != nil {
		_ = close(adopted)
		_ = unregister(s._runtime, &conn.task)
		signal_release(&conn.signal)
		server_handshake_release(conn)
		server_connection_give(s, conn)
		return
	}

	_ = wake(s._runtime, &conn.task)

	return
}

server_drain :: proc(s: ^Server) {
	sync.atomic_store(&s._draining, true)
	if sync.atomic_load(&s._shutdown) {
		s._stop = { at = sync.atomic_load(&s._stop_at), epoch = sync.atomic_load(&s._stop_epoch) }
	}

	if s._listening {
		_ = close(s._listener)
		s._listening = false
	}

	server_close_parked(s)
	if s._h3_on {
		h3_server_shutdown(&s._h3, s._stop)
	}

	sync.lock(&s._mutex)
	for conn in s._connections {
		server_connection_shutdown(conn)
	}

	sync.unlock(&s._mutex)
}

server_combine :: proc(a, b: Resume_Result) -> Resume_Result {
	if a == .Yield || b == .Yield {
		return .Yield
	}

	return .Waiting
}

server_stopping :: proc(s: ^Server) -> bool {
	return sync.atomic_load(&s._shutdown) || sync.atomic_load(&s._draining)
}

server_release :: proc(s: ^Server) {
	any_thread_close(&s._gate)
	if s._listening {
		_ = close(s._listener)
		s._listening = false
	}

	server_close_parked(s)
	if s._h3_on {
		h3_server_destroy(&s._h3)
		s._h3_on = false
	}

	if s._signal != {} {
		signal_detach(s._signal)
		signal_release(&s._signal)
	}

	delete(s._connections)
	server_memory_end(s)
	any_thread_zero(s, offset_of(Server, _gate))
}

server_connection_shutdown :: proc(conn: ^Server_Connection) {
	if !sync.atomic_load(&conn.serving) {
		return
	}

	switch conn.protocol {
	case .HTTP1:
		h1_server_shutdown(&conn.h1, {})
	case .HTTP2:
		h2_server_shutdown(conn.h2, conn.server._stop)
	case .HTTP3:
	}
}

server_connection_resume :: proc(data: rawptr) -> Resume_Result {
	conn := cast(^Server_Connection)data
	sync.atomic_store(&conn.idle, false)
	server_connection_unparked(conn)
	result := server_connection_serve(conn)

	if result != .Done {
		sync.atomic_store(&conn.idle, server_connection_idle(conn))
		server_connection_parked(conn, result)
	}

	return result
}

server_connection_unparked :: proc(conn: ^Server_Connection) {
	at := sync.atomic_load(&conn.unit_parked_at)

	if at == 0 {
		return
	}

	now := i64(rt.clock_tick()._nsec)
	sync.atomic_add(&conn.unit_parked_for, max(now - at, 0))
	sync.atomic_store(&conn.unit_parked_at, 0)
}

server_connection_parked :: proc(conn: ^Server_Connection, result: Resume_Result) {
	tls_record_source_settle(&conn._records)
	conn._records.established = conn.exchanged || server_connection_in_exchange(conn)

	moved := server_connection_moved(conn)

	if !conn._records.unit_held {
		conn.unit_moved_from = moved
		sync.atomic_store(&conn.unit_parked_for, 0)
		sync.atomic_store(&conn.unit_moved, 0)
		return
	}

	sync.atomic_store(&conn.unit_moved, i64(moved - conn.unit_moved_from))
	if result == .Waiting && server_connection_on_peer(conn) {
		sync.atomic_store(&conn.unit_parked_at, i64(rt.clock_tick()._nsec))
	}
}

server_connection_in_exchange :: proc(conn: ^Server_Connection) -> bool {
	#partial switch conn.phase {
	case .Serve_H1:
		return conn.active || conn.h1._out_at < conn.h1._out_used
	case .Serve_H2:
		return conn.h2 != nil && conn.h2._high > 0
	case .Serve_WS:
		return true
	}

	return false
}

server_connection_moved :: proc(conn: ^Server_Connection) -> int {
	t := conn.stream._tls

	if t == nil || t.server == nil {
		return 0
	}

	return tls_api.server_async_moved(t.server)
}

server_connection_on_peer :: proc(conn: ^Server_Connection) -> bool {
	stream := &conn.stream
	t := stream._tls

	if t == nil || t.server == nil || stream_waits_for_records(stream) {
		return false
	}

	if tls_api.server_async_record_partial(t.server) || stream_tls_sending(stream) {
		return true
	}

	if t.write_started && !t.write_done {
		return true
	}

	#partial switch conn.phase {
	case .Serve_H1:
		return conn.h1._want_read || conn.h1._out_at < conn.h1._out_used
	case .Serve_H2:
		if conn.h2 == nil {
			return false
		}

		d := &conn.h2._driver

		return d.ingress_len > 0 || h2_driver_output_pending(d)
	}

	return false
}

server_connection_serve :: proc(conn: ^Server_Connection) -> Resume_Result {
	s := conn.server

	for {
		switch conn.phase {
		case .Begin:
			conn._load = { gauge = &s._gauge, backing = s._allocator }
			if options, secure := s._config.tls.?; secure {
				options.next_protos = s._alpn[:s._alpn_count]
				options.require_alpn = .HTTP1 not_in s._config.protocols
				pooled := tls_record_pooled(options.stream.allocator)

				if options.stream.allocator.procedure != nil {
					conn._load.backing = options.stream.allocator
				}

				options.stream.allocator = load_allocator(&conn._load)
				records: TLS_Records
				if pooled {
					records = tls_record_source_init(
						&conn._records,
						&s._records,
						conn._load.backing,
					)
					tls_record_source_waits(
						&conn._records,
						&records,
						s._runtime,
						&conn.task,
						server_connection_tls_control(conn),
					)
					conn._records.wait_begun = server_record_wait_begun
					conn._records.wait_admit = server_record_wait_admit
					conn._records.wait_begun_user = conn
					conn._records.settles = true
				}

				if error := accept_tls_begin_records(
					&conn.stream,
					&conn.task,
					conn.socket,
					options,
					records,
					{},
					server_connection_stream_slot(conn),
				);
				   error != nil {
					_ = close(conn.socket)
					conn.phase = .Finished
					return .Done
				}

				conn.phase = .Handshake
				continue
			}

			if error := accept_tcp(
				&conn.stream,
				&conn.task,
				conn.socket,
				{ allocator = load_allocator(&conn._load) },
			);
			   error != nil {
				_ = close(conn.socket)
				conn.phase = .Finished
				return .Done
			}

			conn.phase = .Choose
		case .Handshake:
			server_handshake_runs(conn, rt.clock_tick())
			if error := stream_drive(&conn.stream); error != nil {
				server_handshake_release(conn)
				conn.phase = .Abort
				continue
			}

			error := accept_tls_finish(&conn.stream)

			if tls := conn.stream._tls;
			   tls != nil &&
			       tls.server != nil &&
			       tls_api.server_async_stats(tls.server).read_records > 0 {
				sync.atomic_store(&conn.hello, true)
			}

			if error == .Pending {
				server_handshake_waits(conn, server_handshake_awaits_client(conn), rt.clock_tick())

				result, failed := server_stream_wait(s._runtime, &conn.stream)

				if failed == nil {
					return result
				}

				error = failed
			}

			server_handshake_release(conn)
			if error != nil {
				conn.phase = .Abort
				continue
			}

			conn.phase = .Choose
		case .Choose:
			if server_stopping(s) {
				conn.phase = .Close
				continue
			}

			_, secure := s._config.tls.?

			if server_choose(s._config.protocols, secure, conn.stream.protocol) == .HTTP2 {
				if !server_connection_h2(conn) {
					conn.phase = .Close
					continue
				}

			} else {
				http1 := s._config.http1
				http1.blocks = block_pools_current(&s._blocks)
				http1.buffers = block_pools_buffers(&s._blocks)
				if h1_server_begin(
					&conn.h1,
					&conn.task,
					&conn.stream,
					http1,
					server_h1_handler,
					conn,
				) != nil {
					conn.phase = .Close
					continue
				}

				conn.phase = .Serve_H1
			}

			conn.protocol = .HTTP2 if conn.phase == .Serve_H2 else .HTTP1
			sync.atomic_store(&conn.serving, true)
			if server_stopping(s) {
				if conn.phase == .Serve_H1 {
					h1_server_shutdown(&conn.h1, {})
				} else {
					h2_server_shutdown(
						conn.h2,
						{
							at = sync.atomic_load(&s._stop_at),
							epoch = sync.atomic_load(&s._stop_epoch),
						},
					)
				}
			}
		case .Serve_H1:
			result := h1_server_resume(&conn.h1)

			if result != .Done {
				return result
			}

			if conn.active && conn.request._ws != nil {
				if up, upgraded := h1_server_detach(&conn.h1); upgraded {
					if ws_session_bind(conn.request._ws, up) == nil {
						_ = h1_server_release_buffers(&conn.h1)
						conn.phase = .Serve_WS
						continue
					}
				}
			}

			server_h1_abandon(conn)
			conn.phase = .Close
		case .Serve_WS:
			if server_stopping(s) && !conn.going_away {
				conn.going_away = true
				_ = ws_session_close(conn.request._ws, 1001, "server shutdown")
			}

			result := ws_session_resume(conn.request._ws)

			if result != .Done {
				return result
			}

			server_ws_end(conn)
			conn.phase = .Quiesce
		case .Serve_H2:
			return h2_server_resume(conn.h2)
		case .Close:
			if conn.closing == {} {
				conn.closing = deadline_after(s._runtime, SERVER_CLOSE_TIMEOUT)
			}

			error := stream_close(&conn.stream, conn.closing)

			if error == .Pending {
				result, failed := server_stream_wait(s._runtime, &conn.stream)

				if failed == nil {
					return result
				}

				conn.phase = .Abort
				continue
			}

			conn.phase = .Quiesce
		case .Abort:
			stream_abort(&conn.stream)
			conn.aborted = true
			conn.phase = .Quiesce
		case .Quiesce:
			if result := stream_teardown(&conn.stream); result != .Done {
				return result
			}

			conn.phase = .Finished
		case .Finished:
			return .Done
		}
	}
}

server_connection_h2 :: proc(conn: ^Server_Connection) -> bool {
	s := conn.server
	config := s._config.http2
	config.scope = s._config.scope
	config.connection_limits = s._config.connection_limits
	backing := config.allocator

	if backing.procedure == nil {
		backing = s._allocator
	}

	if budget.managed(s._config.scope) {
		config.allocator = backing
	} else if config.allocator.procedure == nil {
		config.allocator = server_connection_allocator(conn)
		config.reserve_tables = conn._heap.region != nil
		budget.slot_heap_extend(&conn._heap, block_pools_h2_extensions(&s._blocks))
		conn._load.gauge = &s._gauge
		conn._load.backing = backing
		config.request_allocator = load_allocator(&conn._load)
	} else {
		conn._load.gauge = &s._gauge
		conn._load.backing = backing
		config.allocator = load_allocator(&conn._load)
	}

	config.request_bytes = s._config.request_bytes
	config.blocks = block_pools_current(&s._blocks)
	config.lifetime_pairs = block_pools_pairs(&s._blocks)
	config.buffers = block_pools_h2_buffers(&s._blocks)

	conn.h2 = server_connection_h2_record(conn)
	if conn.h2 == nil {
		return false
	}

	if h2_server_begin(conn.h2, &conn.task, &conn.stream, config, server_h2_handler, conn) != nil {
		return false
	}

	conn.phase = .Serve_H2

	return true
}

server_connection_cancel :: proc(data: rawptr) -> Resume_Result {
	conn := cast(^Server_Connection)data
	sync.atomic_store(&conn.idle, false)
	sync.atomic_store(&conn.unit_parked_at, 0)

	switch conn.phase {
	case .Begin:
		_ = close(conn.socket)
		conn.phase = .Finished
		return .Done
	case .Finished:
		return .Done
	case .Serve_H2:
		return h2_server_cancel(conn.h2)
	case .Serve_H1:
		conn.aborted = true
		return h1_server_cancel(&conn.h1)
	case .Serve_WS:
		if result := ws_session_cancel(conn.request._ws); result != .Done {
			return result
		}

		server_h1_abandon(conn)
	case .Handshake, .Choose, .Close, .Abort, .Quiesce:
	}

	if !conn.aborted {
		conn.aborted = true
		stream_abort(&conn.stream)
	}

	conn.phase = .Quiesce

	return stream_teardown(&conn.stream)
}

server_connection_done :: proc(data: rawptr) {
	conn := cast(^Server_Connection)data
	s := conn.server
	sync.atomic_store(&conn.idle, false)
	server_h2_release_records(conn)
	if conn.h2 != nil {
		h2_server_destroy(conn.h2)
	}

	h1_server_destroy(&conn.h1)
	if conn.deferred_begun {
		deferred_destroy(&conn.deferred)
		conn.deferred_begun = false
	}

	stream_destroy(&conn.stream)
	tls_record_source_end(&conn._records)
	signal := conn.signal
	server_handshake_release(conn)

	sync.lock(&s._mutex)
	for item, i in s._connections {
		if item == conn {
			unordered_remove(&s._connections, i)
			break
		}
	}

	server_connection_give(s, conn)
	sync.unlock(&s._mutex)
	_ = signal_wake(signal)
	signal_release(&signal)
}

server_stream_wait :: proc(r: ^Runtime, stream: ^Stream) -> (Resume_Result, Error) {
	error := stream_wait(stream, false, false, {})

	switch error {
	case .Pending:
		return .Waiting, {}
	case nil:
		return .Yield, {}
	}

	return .Done, error
}

server_h1_handler :: proc(c: ^H1_Server, request: ^H1_Request, user: rawptr) -> Resume_Result {
	conn := cast(^Server_Connection)user
	s := conn.server
	rec := &conn.request

	if request.closed {
		server_h1_abandon(conn)
		return .Done
	}

	if !conn.active {
		conn.active = true
		rec^ = {
			_via    = Server_H1{ c, request },
			_server = s,
			_owner  = conn,
			_peer   = stream_peer_identity(&conn.stream),
		}
	}

	if !rec._closed && rec._inline && c._response_done {
		rec._closed = true
	}

	if !rec._closed && rec._exchange != nil {
		#partial switch rec._exchange.state {
		case .Complete:
			rec._closed = true
		case .Cancelled, .Failed:
			rec._closed, rec._reset = true, true
			rec._reason = .Host_Cancelled
		}
	}

	result := server_call(s, rec)

	if result == .Done {
		if !request_closed(rec) && rec._exchange != nil && !rec._owned {
			_ = h1_respond_abandon(c)
		}

		server_h1_end(conn)
	}

	return result
}

server_call :: proc(s: ^Server, rec: ^Server_Request) -> Resume_Result {
	if rec._finished {
		return .Done if request_closed(rec) else .Waiting
	}

	result := server_handler_run(s, rec)

	if result == .Done && rec._owned && !request_closed(rec) {
		rec._finished = true
		return .Waiting
	}

	return result
}

server_handler_run :: proc(s: ^Server, rec: ^Server_Request) -> Resume_Result {
	outer := coding_server_limit
	coding_server_limit = request_coding_limit(rec)
	defer coding_server_limit = outer

	return s._handler(rec, cast(^Server_Response)rec, s._user)
}

server_answer_release :: proc(rec: ^Server_Request) {
	server_ws_orphan(rec)
	if rec._owned {
		exchange_destroy(&rec._answer)
		rec._owned = false
	}
}

server_h1_abandon :: proc(conn: ^Server_Connection) {
	if !conn.active {
		return
	}

	s := conn.server
	rec := &conn.request
	rec._closed, rec._reset = true, true
	if ws_session_valid(rec._ws) {
		rec._ws._end_copy = nil
	}

	server_ws_orphan(rec)

	if rec._reason == nil {
		ended := conn.h1._error
		rec._reason = ended if ended != nil else .Host_Cancelled
	}

	_ = server_call(s, rec)
	server_h1_end(conn)
}

server_ws_end :: proc(conn: ^Server_Connection) {
	s := conn.server
	rec := &conn.request
	rec._closed, rec._reset = true, !rec._ws_end.clean
	if !rec._ws_end.clean {
		rec._reason = ws_end_error(rec._ws_end)
	}

	if ws_session_valid(rec._ws) {
		rec._ws._end_copy = nil
	}

	server_ws_orphan(rec)
	_ = server_handler_run(s, rec)
	server_h1_end(conn)
}

server_ws_orphan :: proc(rec: ^Server_Request) {
	if ws_session_valid(rec._ws) {
		ws_session_orphan(rec._ws)
	}

	rec._ws = nil
}

server_h1_end :: proc(conn: ^Server_Connection) {
	conn.active = false
	conn.exchanged = true
	server_answer_release(&conn.request)
	conn.request = {}
	if conn.deferred_begun {
		deferred_destroy(&conn.deferred)
		conn.deferred_begun = false
	}
}

server_h2_handler :: proc(h2: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result {
	conn := cast(^Server_Connection)user
	s := conn.server
	rec := cast(^Server_Request)request.user

	if rec == nil {
		made := cast(^Server_Request)h2_request_storage(
			request,
			size_of(Server_Request),
			align_of(Server_Request),
		)

		if made == nil {
			return .Done
		}

		made^ = {
			_via    = Server_H2{ h2, request },
			_server = s,
			_peer   = stream_peer_identity(&conn.stream),
		}

		rec = made
		request.user = rec
	}

	result := server_call(s, rec)

	if result == .Done && rec._inline && !request.closed {
		rec._finished = true
		return .Waiting
	}

	if result == .Done {
		request.user = nil
		server_answer_release(rec)
		conn.exchanged = true
	}

	return result
}

server_h2_release_records :: proc(conn: ^Server_Connection) {
	if conn.h2 == nil || conn.h2._self != conn.h2 {
		return
	}

	for st in conn.h2._requests {
		if st == nil || st.request.user == nil {
			continue
		}

		rec := cast(^Server_Request)st.request.user
		server_answer_release(rec)
		st.request.user = nil
	}
}

server_h3_handler :: proc(l: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result {
	s := cast(^Server)user
	rec := cast(^Server_Request)request.user

	if rec == nil {
		made, allocation := new(Server_Request, h3_request_allocator(request))

		if allocation != nil {
			return .Done
		}

		made^ = {
			_via    = Server_H3{ l, request },
			_server = s,
		}

		rec = made
		request.user = rec
	}

	result := server_call(s, rec)

	if result == .Done || (request.closed && l._stopped) {
		request.user = nil
		server_answer_release(rec)
		free(rec, h3_request_allocator(request))
	}

	return result
}

server_request_headers :: proc(r: ^Server_Request) -> []HTTP_Header {
	if r == nil {
		return nil
	}

	switch via in r._via {
	case Server_H1:
		return via.request.headers
	case Server_H2:
		return via.request.headers
	case Server_H3:
		return via.request.headers
	}

	return nil
}
