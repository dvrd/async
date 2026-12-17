package async

import "core:mem"
import "core:strings"
import "core:time"
import http "http"
import http_api "http"
import tls_api "tls"

CLIENT_DEFAULT_CONNECTIONS :: 6
CLIENT_DEFAULT_MAX_QUEUED :: 1024
CLIENT_DEFAULT_DIAL_TIMEOUT :: 10 * time.Second
CLIENT_DEFAULT_TIMEOUT :: 30 * time.Second
CLIENT_NO_DEADLINE :: Deadline{at = max(i64), epoch = 0}
CLIENT_DEFAULT_BODY_IDLE_TIMEOUT :: 30 * time.Second
CLIENT_BODY_IDLE_OFF :: time.Duration(-1)

CLIENT_H3_TIMEOUT :: CLIENT_DEFAULT_TIMEOUT
CLIENT_CLOSE_TIMEOUT :: 5 * time.Second
CLIENT_DIAL_RETRY :: 100 * time.Millisecond
CLIENT_DIAL_RETRY_MAX :: 2 * time.Second

Client_Config :: struct {
	dial:            Dial_Config,
	dial_timeout:    time.Duration,
	head_timeout:    time.Duration,
	body_idle_timeout: time.Duration,
	protocols:       bit_set[Protocol],
	max_connections: int,
	max_queued:      int,
	max_connection_duration: time.Duration,
	http1:           H1_Exchange_Config,
	http2:           H2_Client_Config,
	h3_pool:         ^H3_Pool,
	allocator:       mem.Allocator,
}

Client :: struct {
	_self:       ^Client,
	_runtime:    ^Runtime,
	_task:       ^Task,
	_config:     Client_Config,
	_alpn:       [2]string,
	_alpn_count: int,
	_secure:     bool,
	_conns:      [dynamic]^Client_Connection,
	_exchanges:  [dynamic]^Client_Exchange,
	_dial_tls:   TLS_Error,
	_dial_failures: int,
	_dial_retry:    Deadline,
	_known:      bool,
	_driven:     bool,
	_changed:    bool,
	_closing:    bool,
	_drain:      Deadline,
	_drained:    bool,
	_cancelled:  bool,
}

Client_Response :: struct {
	protocol:       Protocol,
	status:         HTTP_Status,
	headers:        []HTTP_Header,
	content_length: i64,
	coding:         Coding,
}

Client_Failure_Detail :: struct {
	error:    Error,
	protocol: Protocol,
	http:     http.Error,
	decode:   Coding_Decode_Error,
	h2:       H2_Failure_Detail,
	h3:       H3_Failure_Detail,
	tls:      TLS_Error,
	budget:   Budget_Scope_Error,
}

client_failure_cause :: proc(f: Client_Failure_Detail) -> Error {
	if f.error == nil {
		return nil
	}

	if f.budget != .None {
		return f.budget
	}

	if f.decode != .None {
		return f.decode
	}

	if f.http != nil && f.http != .IO_Failed && f.http != .Deadline_Failed {
		return http_cause(f.http)
	}

	if f.protocol == .HTTP2 && f.h2.engine != nil {
		return http2_cause(f.h2.engine)
	}

	if f.tls != nil {
		return tls_cause(f.tls)
	}

	if f.protocol == .HTTP3 {
		f3 := f.h3
		f3.error = f.error
		return h3_failure_cause(f3)
	}

	return f.error
}

Client_Exchange :: struct {
	_self:           ^Client_Exchange,
	_client:         ^Client,
	_state:          Client_Exchange_State,
	_request:        ^HTTP_Request,
	_mapped:         HTTP_Request,
	_mapped_headers: []HTTP_Header,
	_mapped_from:    mem.Allocator,
	_close:          bool,
	_content_length: i64,
	_deadline:       Deadline,
	_tcp_deadline:   Deadline,
	_head_bound:     bool,
	_h3_halved:      bool,
	_conn:           ^Client_Connection,
	_h1:             H1_Exchange,
	_h2:             H2_Exchange,
	_h3:             H3_Exchange,
	_written:        i64,
	_finished:       bool,
	_trailers:       bool,
	_replay:         bool,
	_fell_back:      bool,
	_reused:         bool,
	_retried:        bool,
	_cancelled:      bool,
	_error:          Error,
	_failure:        Client_Failure_Detail,
	_seen:           Client_H3_Seen,
}

Client_Exchange_State :: enum u8 {
	Idle,
	Queued,
	HTTP1,
	H2,
	H3,
	Failed,
}

Client_H3_Seen :: struct {
	head, done: bool,
	bytes:      int,
	error:      Error,
}

Client_Connection :: struct {
	stream:   Stream,
	state:    Client_Connection_State,
	h2:       H2_Client,
	exchange: ^Client_Exchange,
	deadline: Deadline,
	served:   int,
	aged_at:  Deadline,
	retired:  bool,
}

Client_Connection_State :: enum u8 {
	Dialing,
	Idle,
	Busy,
	H2,
	Closing,
	Quiesce,
}

client_begin :: proc(c: ^Client, task: ^Task, config: Client_Config) -> Error {
	if c == nil || task == nil || task.runtime == nil {
		return General_Error.Invalid_Config
	}

	if c._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	settings, valid := client_config_resolve(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	_, secure := settings.dial.tls.?

	if secure && task.on_cancel == nil {
		return General_Error.Invalid_Config
	}

	c^ = {
		_runtime = task.runtime,
		_task    = task,
		_config  = settings,
		_secure  = secure,
	}

	c._alpn, c._alpn_count = server_alpn(settings.protocols)
	c._conns = make([dynamic]^Client_Connection, settings.allocator)
	c._exchanges = make([dynamic]^Client_Exchange, settings.allocator)
	c._self = c

	return {}
}

client_resume :: proc(c: ^Client) -> Resume_Result {
	if !client_valid(c) {
		return .Done
	}

	if !owner_resume(c._task, "client_resume") {
		return .Done
	}

	client_enter(c)
	defer c._driven = false
	result := Resume_Result.Waiting
	changed := c._changed
	c._changed = false

	for x in c._exchanges {
		if x._state != .H3 {
			continue
		}

		before := client_h3_seen(x)
		step := h3_exchange_resume(&x._h3)

		if client_h3_retry(c, x) || client_h3_fallback(c, x) {
			changed = true
			continue
		}

		client_h3_extend(c, x)

		if x._state == .H3 && x._replay && x._error == nil {
			if h3_exchange_finish(&x._h3) != .Pending {
				x._replay = false
				changed = true
			}
		}

		if client_h3_seen(x) != before {
			changed = true
		}

		if step == .Yield {
			result = .Yield
		}
	}

	for conn in c._conns {
		if conn.state == .Dialing {
			step, finished := client_dial_step(c, conn)
			changed = changed || finished
			result = server_combine(result, step)
		}
	}

	if client_retire_aged(c) {
		changed = true
	}

	if client_assign_queued(c) {
		changed = true
	}

	for x in c._exchanges {
		if x._state == .HTTP1 && x._error == nil {
			result = server_combine(result, client_h1_wait(c, x))
		}
	}

	for x in c._exchanges {
		if x._state == .H2 && x._replay && x._error == nil {
			if h2_exchange_finish(&x._h2) != .Pending {
				x._replay = false
				changed = true
			}
		}
	}

	for i := 0; i < len(c._conns); {
		conn := c._conns[i]

		if step, gone := client_connection_step(c, conn); gone {
			client_connection_free(c, conn)
			ordered_remove(&c._conns, i)
			changed = true
			continue
		} else {
			result = server_combine(result, step)
		}

		i += 1
	}

	for x in c._exchanges {
		if client_retry(c, x) {
			changed = true
		}
	}

	if c._dial_retry != {} && client_waiting(c) && !deadline_expired(c._runtime, c._dial_retry) {
		if sleep_until_earlier(c._runtime, c._dial_retry) == nil {
			result = .Yield
		}
	}

	for x in c._exchanges {
		if x._state != .Queued || x._tcp_deadline == {} {
			continue
		}

		if deadline_expired(c._runtime, x._tcp_deadline) {
			client_exchange_fail(x, .Deadline_Exceeded)
			changed = true
		} else if sleep_until_earlier(c._runtime, x._tcp_deadline) == nil {
			result = .Yield
		}
	}

	if c._closing {
		if !c._drained && c._drain != {} && deadline_expired(c._runtime, c._drain) {
			c._drained = true
			for x in c._exchanges {
				client_exchange_cancel(x)
			}

			changed = true
		}

		if len(c._exchanges) == 0 && len(c._conns) == 0 {
			return .Done
		}

		if !c._drained &&
		   c._drain != {} &&
		   sleep_until_earlier(c._runtime, c._drain) == nil {
			result = .Yield
		}
	}

	if changed || c._changed {
		return .Yield
	}

	return result
}

client_cancel :: proc(c: ^Client) -> Resume_Result {
	if !client_valid(c) {
		return .Done
	}

	if !owner_resume(c._task, "client_cancel") {
		return .Done
	}

	if !c._cancelled {
		c._cancelled = true
		for x in c._exchanges {
			client_exchange_cancel(x)
		}

		for conn in c._conns {
			if conn.state != .H2 {
				stream_abort(&conn.stream)
				conn.state = .Quiesce
			}
		}
	}

	result := Resume_Result.Done

	for conn in c._conns {
		if conn.state == .H2 {
			result = client_cancel_combine(result, h2_client_cancel(&conn.h2))
		} else {
			result = client_cancel_combine(result, stream_teardown(&conn.stream))
		}
	}

	return result
}

client_cancel_combine :: proc(a, b: Resume_Result) -> Resume_Result {
	if a == .Yield || b == .Yield {
		return .Yield
	}

	if a == .Waiting || b == .Waiting {
		return .Waiting
	}

	return .Done
}

client_shutdown :: proc(c: ^Client, deadline: Deadline) -> Error {
	if !client_valid(c) {
		return .Not_Initialized
	}

	if !is_current_task(c._task) {
		return .Wrong_Task
	}

	if !deadline_valid(c._runtime, deadline) {
		return General_Error.Invalid_Config
	}

	client_enter(c)
	if c._closing {
		return {}
	}

	c._closing, c._drain = true, deadline
	for conn in c._conns {
		#partial switch conn.state {
		case .Idle:
			client_connection_close(c, conn, true)
		case .Dialing:
			stream_abort(&conn.stream)
			conn.state = .Quiesce
		case .H2:
			_ = h2_client_shutdown(&conn.h2, deadline)
		}
	}

	for x in c._exchanges {
		if x._state == .Queued {
			client_exchange_fail(x, .Handle_Closed)
		}
	}

	c._changed = true

	return {}
}

client_destroy :: proc(c: ^Client) {
	if c == nil || c._self != c {
		return
	}

	if !owner_or_idle(c._task, "client_destroy") {
		return
	}

	for x in c._exchanges {
		#partial switch x._state {
		case .HTTP1:
			x._state = .Failed
		case .H3:
			h3_exchange_release(&x._h3)
			x._state = .Failed
		case .Queued, .Idle:
			x._state = .Failed
		}

		if x._error == nil {
			x._error = .Handle_Closed
		}

		x._client, x._conn = nil, nil
	}

	for conn in c._conns {
		client_connection_free(c, conn)
	}

	delete(c._conns)
	delete(c._exchanges)
	c^ = {}
}

Client_Exchange_Config :: struct {
	deadline: Deadline,
}

client_exchange_begin :: proc(
	c: ^Client,
	x: ^Client_Exchange,
	request: ^HTTP_Request,
	content_length: i64 = -1,
	config: Client_Exchange_Config = {},
) -> Error {
	if x == nil || request == nil {
		return General_Error.Invalid_Config
	}

	if !client_valid(c) {
		return .Not_Initialized
	}

	if !is_current_task(c._task) {
		return .Wrong_Task
	}

	if x._self == x {
		return General_Error.Already_Initialized
	}

	deadline := config.deadline
	unbounded := deadline == CLIENT_NO_DEADLINE

	if content_length < -1 { return General_Error.Invalid_Config }
	if !unbounded && !deadline_valid(c._runtime, deadline) { return General_Error.Invalid_Config }
	if len(request.body) > 0 { return General_Error.Invalid_Config }
	if len(request.trailers) > 0 { return General_Error.Invalid_Config }

	client_enter(c)
	if c._cancelled {
		return .Host_Cancelled
	}

	if c._closing {
		return .Handle_Closed
	}

	url, parsed := http_api.url_parse(request.url)

	if parsed == nil && http_api.url_is_websocket(url) {
		parsed = .Invalid_URL
	}

	if parsed == nil && url.secure && !c._secure {
		parsed = .Insecure_URL
	} else if parsed == nil && !url.secure && c._secure {
		parsed = .Invalid_URL
	}

	if parsed != nil {
		return client_begin_failed(x, General_Error.Invalid_Config, { http = parsed })
	}

	x^ = {
		_self           = x,
		_client         = c,
		_state          = .Queued,
		_request        = request,
		_content_length = content_length,
		_deadline       = {} if unbounded else deadline,
		_tcp_deadline   = {} if unbounded else client_tcp_deadline(c, deadline),
		_head_bound     = !unbounded && deadline == {},
	}

	if error, reason := client_request_map(c, x, request); error != nil {
		return client_begin_failed(x, error, { http = reason })
	}

	if _, error := append(&c._exchanges, x); error != nil {
		client_request_unmap(x)
		x^ = {}
		return error
	}

	c._changed = true

	if .HTTP3 in c._config.protocols && url.secure {
		error := client_h3_begin(c, x)

		if error == nil {
			return {}
		}

		if !client_tcp_allowed(c, x, false) {
			failure := Client_Failure_Detail {
				protocol = .HTTP3,
				h3       = h3_exchange_detail(&x._h3, "client_exchange_begin"),
			}

			client_unregister(c, x)
			return client_begin_failed(x, error, failure)
		}

		x._failure.h3 = h3_exchange_detail(&x._h3, "client_exchange_begin")
		x._h3 = {}
		x._fell_back = true
	}

	assert(client_tcp(c))

	bound, error := client_assign(c, x)

	if error == nil && !bound && client_queue_full(c) {
		error = .Capacity
	}

	if error == nil && !bound {
		error = client_dial_more(c)
	}

	if error != nil {
		failure := x._failure
		client_unregister(c, x)
		return client_begin_failed(x, error, failure)
	}

	return {}
}

client_exchange_write :: proc(x: ^Client_Exchange, data: []u8) -> (int, Error) {
	if error := client_exchange_check(x); error != nil {
		return 0, error
	}

	if x._cancelled {
		return 0, client_exchange_cancelled(x)
	}

	n: int
	error: Error
	switch x._state {
	case .Idle, .Failed:
		return 0, x._error if x._error != nil else internal_fault()
	case .Queued:
		return 0, .Pending
	case .HTTP1:
		if x._error != nil {
			return 0, x._error
		}

		n, error = h1_exchange_write(&x._h1, data)
	case .H2:
		n, error = h2_exchange_write(&x._h2, data)
	case .H3:
		n, error = h3_exchange_write(&x._h3, data)
	}

	if error != nil && error != .Pending && client_retry(x._client, x) {
		return 0, .Pending
	}

	x._written += i64(max(n, 0))

	return n, error
}

client_exchange_finish :: proc(x: ^Client_Exchange, trailers: []HTTP_Header = nil) -> Error {
	if error := client_exchange_check(x); error != nil {
		return error
	}

	if x._cancelled {
		return client_exchange_cancelled(x)
	}

	error: Error
	switch x._state {
	case .Idle, .Failed:
		return x._error if x._error != nil else internal_fault()
	case .Queued:
		return .Pending
	case .HTTP1:
		if x._error != nil {
			return x._error
		}

		error = h1_exchange_finish(&x._h1, trailers)
	case .H2:
		error = h2_exchange_finish(&x._h2, trailers)
	case .H3:
		error = h3_exchange_finish(&x._h3, trailers)
	}

	if error != nil && error != .Pending && client_retry(x._client, x) {
		return .Pending
	}

	if error == nil {
		x._finished = true
		x._trailers = x._trailers || len(trailers) > 0
	}

	return error
}

client_exchange_head :: proc(x: ^Client_Exchange) -> (Client_Response, Error) {
	if error := client_exchange_check(x); error != nil {
		return {}, error
	}

	if x._cancelled {
		return {}, client_exchange_cancelled(x)
	}

	switch x._state {
	case .Idle, .Failed:
		return {}, x._error if x._error != nil else internal_fault()
	case .Queued:
		return {}, .Pending
	case .HTTP1:
		if x._error != nil {
			return {}, x._error
		}

		head, error := h1_exchange_head(&x._h1)

		if error != nil {
			if error != .Pending && client_retry(x._client, x) {
				return {}, .Pending
			}

			return {}, error
		}

		return { .HTTP1, head.status, head.headers, head.content_length, head.coding }, {}
	case .H2:
		head, error := h2_exchange_head(&x._h2)

		if error != nil {
			if error != .Pending && client_retry(x._client, x) {
				return {}, .Pending
			}

			return {}, error
		}

		return { .HTTP2, head.status, head.headers, head.content_length, head.coding }, {}
	case .H3:
		head, error := h3_exchange_head(&x._h3)

		if error != nil {
			return {}, error
		}

		return { .HTTP3, head.status, head.headers, head.content_length, head.coding }, {}
	}

	return {}, internal_fault()
}

client_exchange_read :: proc(x: ^Client_Exchange, buffer: []u8) -> (int, Error) {
	if error := client_exchange_check(x); error != nil {
		return 0, error
	}

	if x._cancelled {
		return 0, client_exchange_cancelled(x)
	}

	switch x._state {
	case .Idle, .Failed:
		return 0, x._error if x._error != nil else internal_fault()
	case .Queued:
		return 0, .Pending
	case .HTTP1, .H2:
		if x._error != nil {
			return 0, x._error
		}

		n: int
		error: Error
		if x._state == .HTTP1 {
			n, error = h1_exchange_read(&x._h1, buffer)
		} else {
			n, error = h2_exchange_read(&x._h2, buffer)
		}

		if error != nil && error != .Pending && error != .EOF && client_retry(x._client, x) {
			return 0, .Pending
		}

		return n, error
	case .H3:
		return h3_exchange_read(&x._h3, buffer)
	}

	return 0, internal_fault()
}

client_exchange_trailers :: proc(x: ^Client_Exchange) -> []HTTP_Header {
	if x != nil &&
	   x._self == x &&
	   client_valid(x._client) &&
	   !owner_or_idle(x._client._task, "client_exchange_trailers") {
		return nil
	}

	if client_exchange_check(x) != nil || x._cancelled {
		return nil
	}

	#partial switch x._state {
	case .H2:
		return h2_exchange_trailers(&x._h2)
	case .H3:
		return h3_exchange_trailers(&x._h3)
	}

	return nil
}

client_exchange_cancel :: proc(x: ^Client_Exchange) {
	if x == nil { return }
	if x._self != x { return }
	if x._client == nil { return }
	if !owner_or_idle(x._client._task, "client_exchange_cancel") { return }

	x._cancelled = true
	switch x._state {
	case .Idle, .Failed:
	case .Queued:
		client_exchange_fail(x, .Host_Cancelled)
	case .HTTP1:
		if x._error == nil {
			x._error = .Host_Cancelled
		}
	case .H2:
		h2_exchange_cancel(&x._h2)
	case .H3:
		h3_exchange_cancel(&x._h3)
	}

	x._client._changed = true
}

client_exchange_destroy :: proc(x: ^Client_Exchange) {
	if x == nil || x._self != x {
		return
	}

	c := x._client

	if c != nil && (!client_valid(c) || !owner_or_idle(c._task, "client_exchange_destroy")) {
		return
	}

	#partial switch x._state {
	case .HTTP1:
		if x._error == nil && !x._cancelled && !h1_exchange_response_complete(&x._h1) {
			_ = h1_exchange_drain(&x._h1)
		}

		reusable := h1_exchange_reusable(&x._h1) && x._error == nil
		linger := h1_exchange_response_complete(&x._h1) && x._error == nil && !x._cancelled
		h1_exchange_destroy(&x._h1)
		if conn := x._conn; conn != nil && c != nil {
			conn.exchange = nil
			if reusable && !c._closing && !c._cancelled && !client_aged(c, conn) {
				conn.state = .Idle
			} else {
				client_connection_close(c, conn, linger)
			}
		}
	case .H2:
		h2_exchange_destroy(&x._h2)
	case .H3:
		h3_exchange_destroy(&x._h3)
	}

	if h1_exchange_valid(&x._h1) {
		h1_exchange_destroy(&x._h1)
	}

	if x._h3._self == &x._h3 {
		h3_exchange_release(&x._h3)
		h3_exchange_free(&x._h3)
	}

	if c != nil {
		client_unregister(c, x)
		c._changed = true
	}

	client_request_unmap(x)
	x^ = {}
}

client_exchange_protocol :: proc(x: ^Client_Exchange) -> (Protocol, bool) {
	if x == nil || x._self != x {
		return .HTTP1, false
	}

	if c := x._client; client_valid(c) && !owner_or_idle(c._task, "client_exchange_protocol") {
		return .HTTP1, false
	}

	#partial switch x._state {
	case .HTTP1:
		return .HTTP1, true
	case .H2:
		return .HTTP2, true
	case .H3:
		return .HTTP3, true
	}

	return .HTTP1, false
}

client_exchange_sent :: proc(x: ^Client_Exchange) -> (on_wire: bool, response_started: bool) {
	if x == nil || x._self != x {
		return false, false
	}

	if c := x._client; client_valid(c) && !owner_or_idle(c._task, "client_exchange_sent") {
		return false, false
	}

	#partial switch x._state {
	case .HTTP1:
		return h1_exchange_sent(&x._h1)
	case .H2:
		return h2_exchange_sent(&x._h2)
	case .H3:
		if x._client == nil || !is_current_task(x._client._task) {
			return false, false
		}

		return h3_exchange_sent(&x._h3)
	}

	return false, false
}

client_exchange_failure :: proc(x: ^Client_Exchange) -> Error {
	return client_failure_cause(client_exchange_detail(x, "client_exchange_failure"))
}

client_exchange_failure_protocol :: proc(x: ^Client_Exchange) -> Protocol {
	return client_exchange_detail(x, "client_exchange_failure_protocol").protocol
}

client_exchange_fallback_failure :: proc(x: ^Client_Exchange) -> Error {
	failure := client_exchange_detail(x, "client_exchange_fallback_failure")

	if failure.protocol == .HTTP3 {
		return nil
	}

	return h3_failure_cause(failure.h3)
}

client_exchange_peer_code :: proc(x: ^Client_Exchange) -> u64 {
	failure := client_exchange_detail(x, "client_exchange_peer_code")
	#partial switch failure.protocol {
	case .HTTP2:
		return u64(failure.h2.peer_code)
	case .HTTP3:
		return failure.h3.peer_code
	}

	return 0
}

client_exchange_not_processed :: proc(x: ^Client_Exchange) -> bool {
	failure := client_exchange_detail(x, "client_exchange_not_processed")
	#partial switch failure.protocol {
	case .HTTP2:
		return failure.h2.not_processed
	case .HTTP3:
		return failure.h3.not_processed
	}

	return false
}

client_exchange_detail :: proc(x: ^Client_Exchange, name: string) -> Client_Failure_Detail {
	if x == nil {
		return {}
	}

	if x._self != x {
		failure := x._failure
		failure.error = x._error
		return failure
	}

	if c := x._client; client_valid(c) && !owner_or_idle(c._task, name) {
		return {}
	}

	failure := x._failure
	failure.error = x._error
	#partial switch x._state {
	case .HTTP1:
		failure.protocol = .HTTP1
		h1 := &x._h1
		failure.http, failure.decode, failure.budget = h1._failure, h1._decode_failure,
			h1._budget_failure
		if failure.error == nil {
			failure.error = h1._error
		}
	case .H2:
		failure.protocol = .HTTP2
		failure.h2 = h2_exchange_detail(&x._h2, name)
		failure.http, failure.decode, failure.budget = failure.h2.http, failure.h2.decode,
			failure.h2.budget
		if failure.error == nil {
			failure.error = failure.h2.error
		}
	case .H3:
		failure.protocol = .HTTP3
		if x._client != nil && is_current_task(x._client._task) {
			failure.h3 = h3_exchange_detail(&x._h3, name)
		}

		failure.http, failure.decode = failure.h3.http, failure.h3.decode
		if failure.error == nil {
			failure.error = failure.h3.error
		}
	}

	if failure.tls == nil {
		#partial switch x._state {
		case .HTTP1, .H2:
			if conn := x._conn; conn != nil && x._client != nil {
				failure.tls = stream_tls_failure(&conn.stream)
			}
		}
	}

	if failure.tls == nil && failure.h3.client == .Certificate {
		failure.tls = tls_api.Protocol_Error.Bad_Certificate
	}

	return failure
}

client_valid :: proc(c: ^Client) -> bool {
	return c != nil && c._self == c
}

client_config_resolve :: proc(config: Client_Config) -> (Client_Config, bool) {
	result := config

	if result.protocols == {} {
		result.protocols = { .HTTP1, .HTTP2 }
	}

	if result.dial_timeout == 0 {
		result.dial_timeout = CLIENT_DEFAULT_DIAL_TIMEOUT
	}

	if result.head_timeout == 0 {
		result.head_timeout = CLIENT_DEFAULT_TIMEOUT
	}

	if result.max_connections == 0 {
		result.max_connections = CLIENT_DEFAULT_CONNECTIONS
	}

	if result.max_queued == 0 {
		result.max_queued = CLIENT_DEFAULT_MAX_QUEUED
	}

	idle, idle_valid := client_body_idle_resolve(result.body_idle_timeout)
	result.body_idle_timeout = idle
	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	result.dial.dns_ids = nil
	_, alpn := config.dial.tls.?

	if alpn {
		alpn = config.dial.tls.?.next_protos != nil
	}

	valid :=
		idle_valid &&
		config.dial.deadline == {} &&
		config.http1.deadline == {} &&
		config.http1.body_idle_timeout == 0 &&
		config.http2.body_idle_timeout == 0 &&
		!alpn &&
		result.dial.host != "" &&
		result.dial.port > 0 &&
		result.dial.port <= 65535 &&
		result.dial_timeout > 0 &&
		result.head_timeout > 0 &&
		result.max_connections > 0 &&
		result.max_queued > 0 &&
		result.max_connection_duration >= 0 &&
		result.dial.connect_attempt_delay >= 0 &&
		(.HTTP3 not_in result.protocols || result.h3_pool != nil) &&
		(.HTTP3 not_in result.protocols || config.dial.tls != nil)

	return result, valid
}

client_body_idle_resolve :: proc(timeout: time.Duration) -> (time.Duration, bool) {
	switch {
	case timeout == 0:
		return CLIENT_DEFAULT_BODY_IDLE_TIMEOUT, true
	case timeout == CLIENT_BODY_IDLE_OFF:
		return timeout, true
	case timeout < 0:
		return timeout, false
	}

	return timeout, true
}

client_enter :: proc(c: ^Client) {
	if c._driven {
		return
	}

	c._driven = true
	for conn in c._conns {
		if conn.state == .H2 {
			continue
		}

		if error := stream_drive(&conn.stream); error != nil && conn.state == .Idle {
			stream_abort(&conn.stream)
			conn.state = .Quiesce
		}
	}
}

client_exchange_cancelled :: proc(x: ^Client_Exchange) -> Error {
	return x._error if x._error != nil else .Host_Cancelled
}

client_exchange_check :: proc(x: ^Client_Exchange) -> Error {
	if x == nil || x._self != x {
		return .Not_Initialized
	}

	c := x._client

	if c == nil {
		return {}
	}

	if !client_valid(c) {
		return .Not_Initialized
	}

	if !is_current_task(c._task) {
		return .Wrong_Task
	}

	client_enter(c)

	return {}
}

client_tcp :: proc(c: ^Client) -> bool {
	return c._config.protocols & { .HTTP1, .HTTP2 } != {}
}

client_prior_knowledge :: proc(c: ^Client) -> bool {
	return !c._secure && c._config.protocols & { .HTTP1, .HTTP2 } == { .HTTP2 }
}

client_request_map :: proc(
	c: ^Client,
	x: ^Client_Exchange,
	request: ^HTTP_Request,
) -> (error: Error, reason: http.Error) {
	dropped := 0

	for header in request.headers {
		drop, close, refused := client_connection_field(header)

		if refused {
			return General_Error.Invalid_Config, http_api.HTTP_Error.Reserved_Header
		}

		if drop {
			dropped += 1
			x._close = x._close || close
		}
	}

	if dropped == 0 {
		return {}, {}
	}

	headers, allocation := make([]HTTP_Header, len(request.headers) - dropped, c._config.allocator)

	if allocation != nil {
		return allocation, allocation
	}

	at := 0

	for header in request.headers {
		if drop, _, _ := client_connection_field(header); !drop {
			headers[at] = header
			at += 1
		}
	}

	x._mapped = request^
	x._mapped.headers = headers
	x._mapped_headers, x._mapped_from = headers, c._config.allocator
	x._request = &x._mapped

	return {}, {}
}

client_connection_field :: proc(header: HTTP_Header) -> (drop, close, refused: bool) {
	switch {
	case http_api.ascii_equal_fold(
		header.name,
		"Host",
	), http_api.ascii_equal_fold(header.name, "Content-Length"):
		return true, false, false
	case http_api.ascii_equal_fold(header.name, "Transfer-Encoding"):
		chunked := http_api.ascii_equal_fold(http_api.trim_ows(header.value), "chunked")

		return chunked, false, !chunked
	case http_api.ascii_equal_fold(header.name, "Keep-Alive"),
	     http_api.ascii_equal_fold(header.name, "Proxy-Connection"),
	     http_api.ascii_equal_fold(header.name, "Upgrade"):
		return false, false, true
	case http_api.ascii_equal_fold(header.name, "TE"):
		return false, false, !http_api.ascii_equal_fold(http_api.trim_ows(header.value), "trailers")
	case http_api.ascii_equal_fold(header.name, "Connection"):
		rest := header.value

		for len(rest) > 0 {
			member := rest

			if comma := strings.index_byte(rest, ','); comma >= 0 {
				member, rest = rest[:comma], rest[comma + 1:]
			} else {
				rest = ""
			}

			member = http_api.trim_ows(member)
			switch {
			case member == "":
			case http_api.ascii_equal_fold(member, "close"):
				close = true
			case http_api.ascii_equal_fold(member, "keep-alive"):
			case:
				return false, false, true
			}
		}

		return true, close, false
	}

	return false, false, false
}

client_request_unmap :: proc(x: ^Client_Exchange) {
	if x._mapped_headers != nil {
		delete(x._mapped_headers, x._mapped_from)
	}

	x._mapped_headers, x._mapped = nil, {}
}

client_unregister :: proc(c: ^Client, x: ^Client_Exchange) {
	for item, i in c._exchanges {
		if item == x {
			ordered_remove(&c._exchanges, i)
			return
		}
	}
}

client_exchange_fail :: proc(x: ^Client_Exchange, error: Error) {
	if x._error == nil {
		x._error = error
	}

	if x._state == .Queued && x._failure.tls == nil && x._client != nil {
		x._failure.tls = x._client._dial_tls
	}

	x._state = .Failed
	x._conn = nil
}

client_begin_failed :: proc(
	x: ^Client_Exchange,
	error: Error,
	failure: Client_Failure_Detail,
) -> Error {
	if x._self == x {
		client_request_unmap(x)
	}

	x^ = {
		_error   = error,
		_failure = failure,
	}

	return error
}

client_tcp_deadline :: proc(c: ^Client, deadline: Deadline) -> Deadline {
	if deadline != {} {
		return deadline
	}

	return deadline_after(c._runtime, c._config.head_timeout)
}

client_method_idempotent :: proc(method: http.Method) -> bool {
	#partial switch method {
	case .GET, .HEAD, .OPTIONS, .PUT, .DELETE, .TRACE:
		return true
	}

	return false
}

client_retry_allowed :: proc(c: ^Client, x: ^Client_Exchange) -> bool {
	if c == nil { return false }
	if x._retried { return false }
	if x._cancelled { return false }
	if x._error != nil { return false }
	if x._written > 0 { return false }
	if x._trailers { return false }
	if c._closing { return false }
	if c._cancelled { return false }

	#partial switch x._state {
	case .HTTP1:
		h1 := &x._h1

		return(
			h1_exchange_valid(h1) &&
			h1._error != nil &&
			x._reused &&
			!h1._response_started &&
			!h1._early &&
			h1._body_sent == 0 &&
			(h1._failure == .IO_Failed || h1._failure == .Unexpected_EOF) &&
			client_method_idempotent(x._request.method) \
		)
	case .H2:
		h2 := &x._h2

		return h2._self == h2 && h2._error != nil && !h2._started && h2._failure.not_processed
	}

	return false
}

client_retry :: proc(c: ^Client, x: ^Client_Exchange) -> bool {
	if !client_retry_allowed(c, x) {
		return false
	}

	#partial switch x._state {
	case .HTTP1:
		h1_exchange_destroy(&x._h1)
		if conn := x._conn; conn != nil {
			conn.exchange = nil
			client_connection_close(c, conn, false)
		}
	case .H2:
		h2_exchange_destroy(&x._h2)
	}

	x._conn = nil
	x._retried = true
	x._reused = false
	x._replay = x._finished
	x._state = .Queued
	c._changed = true

	return true
}

client_h3_deadline :: proc(r: ^Runtime, deadline: Deadline) -> Deadline {
	if deadline == {} {
		return deadline_after(r, CLIENT_H3_TIMEOUT)
	}

	remaining := time.Duration(deadline.at - deadline_after(r, 0).at)

	if remaining <= 0 {
		return deadline
	}

	return deadline_after(r, remaining / 2)
}

client_h3_attempt_deadline :: proc(c: ^Client, x: ^Client_Exchange) -> Deadline {
	if x._deadline == {} || client_tcp_allowed(c, x, false) {
		return client_h3_deadline(c._runtime, x._deadline)
	}

	return x._deadline
}

client_h3_extend :: proc(c: ^Client, x: ^Client_Exchange) {
	if x._state != .H3 || !x._h3_halved {
		return
	}

	on_wire, _ := h3_exchange_sent(&x._h3)

	if client_tcp_allowed(c, x, on_wire) {
		return
	}

	x._h3_halved = false
	h3_exchange_deadline(&x._h3, x._deadline)
}

client_h3_begin :: proc(c: ^Client, x: ^Client_Exchange) -> Error {
	dial := c._config.dial
	dial.deadline = client_h3_attempt_deadline(c, x)
	x._h3_halved = x._deadline != {} && dial.deadline != x._deadline
	if options, secure := dial.tls.?; secure {
		options.next_protos = nil
		dial.tls = options
	}

	if error := h3_exchange_begin(
		c._config.h3_pool,
		&x._h3,
		c._task,
		x._request,
		x._content_length,
		dial,
	); error != nil {
		return error
	}

	x._h3._idle_timeout = c._config.body_idle_timeout
	x._h3._head_bound = x._deadline == {}
	x._state = .H3
	x._seen = client_h3_seen(x)

	return {}
}

client_tcp_allowed :: proc(c: ^Client, x: ^Client_Exchange, on_wire: bool) -> bool {
	if client_fallback_allowed(c, x, on_wire) {
		return true
	}

	rejected :=
		x._h3._failure.client == .Request_Rejected ||
		x._failure.h3.client == .Request_Rejected
	replayable := x._written == 0 && !x._trailers

	return client_tcp_open(c, x) && (rejected || !on_wire) && replayable
}

client_fallback_allowed :: proc(c: ^Client, x: ^Client_Exchange, on_wire: bool) -> bool {
	method := x._request.method

	return(
		!on_wire &&
		(method == .GET || method == .HEAD) &&
		x._content_length <= 0 &&
		x._written == 0 &&
		!x._trailers &&
		client_tcp_open(c, x) \
	)
}

client_tcp_open :: proc(c: ^Client, x: ^Client_Exchange) -> bool {
	return(
		!x._cancelled &&
		!x._fell_back &&
		!c._cancelled &&
		!c._closing &&
		client_tcp(c) &&
		(x._head_bound || !deadline_expired(c._runtime, x._tcp_deadline)) \
	)
}

client_h3_retry_cause :: proc(x: ^Client_Exchange) -> bool {
	assert(x != nil)
	failure := &x._h3._failure

	if failure.client == .Request_Rejected {
		return true
	}

	if !failure.lane_lost {
		return false
	}

	if !x._h3._on_wire {
		return true
	}

	return client_method_idempotent(x._request.method)
}

client_h3_retry :: proc(c: ^Client, x: ^Client_Exchange) -> bool {
	h3 := &x._h3

	if h3._error == nil { return false }
	if h3._head || h3._started { return false }
	if !client_h3_retry_cause(x) { return false }
	if x._retried { return false }
	if x._cancelled { return false }
	if x._error != nil { return false }
	if x._written > 0 { return false }
	if x._trailers { return false }
	if c._closing { return false }
	if c._cancelled { return false }

	failure := h3_exchange_detail(h3, "client_exchange_begin")
	on_wire, _ := h3_exchange_sent(h3)
	h3_exchange_destroy(h3)
	x._retried = true
	x._replay = x._finished
	if error := client_h3_begin(c, x); error != nil {
		x._h3 = {}
		x._failure.h3 = failure
		if client_tcp_allowed(c, x, on_wire) {
			client_queue_for_tcp(c, x)
		} else {
			client_exchange_fail(x, error)
		}
	}

	return true
}

client_queue_for_tcp :: proc(c: ^Client, x: ^Client_Exchange) {
	x._fell_back = true
	x._replay = x._finished
	x._state = .Queued
	if x._head_bound {
		x._tcp_deadline = client_tcp_deadline(c, {})
	}
}

client_h3_fallback :: proc(c: ^Client, x: ^Client_Exchange) -> bool {
	h3 := &x._h3

	if h3._error == nil || h3._error == .Host_Cancelled || h3._head {
		return false
	}

	on_wire, _ := h3_exchange_sent(h3)

	if !client_tcp_allowed(c, x, on_wire) {
		return false
	}

	x._failure.h3 = h3_exchange_detail(h3, "client_exchange_begin")
	h3_exchange_destroy(h3)
	client_queue_for_tcp(c, x)

	return true
}

client_h3_seen :: proc(x: ^Client_Exchange) -> Client_H3_Seen {
	h3 := &x._h3

	return {
		head = h3._head,
		done = h3._state == .Done || h3._in_end,
		bytes = h3._in_n - h3._in_at,
		error = h3._error,
	}
}

client_assign :: proc(c: ^Client, x: ^Client_Exchange) -> (bound: bool, error: Error) {
	request := x._request

	for conn in c._conns {
		if conn.state != .H2 || client_aged(c, conn) || !h2_client_can_open(&conn.h2) {
			continue
		}

		begun := h2_exchange_begin(&conn.h2, &x._h2, request, x._content_length, x._tcp_deadline)

		switch begun {
		case nil:
			x._h2._deadline_head = x._head_bound
			x._state, x._conn = .H2, conn
			x._reused = false
			return true, {}
		case .Pending, .Handle_Closed, .Capacity:
			continue
		}

		x._failure.protocol, x._failure.http = .HTTP2, x._h2._failure.http
		return false, begun
	}

	for conn in c._conns {
		if conn.state != .Idle {
			continue
		}

		if client_aged(c, conn) {
			client_connection_close(c, conn, true)
			continue
		}

		if x._retried && conn.served > 0 {
			continue
		}

		if client_stale(conn) {
			stream_abort(&conn.stream)
			conn.state = .Quiesce
			continue
		}

		config := c._config.http1
		config.close = config.close || x._close
		config.deadline = x._tcp_deadline
		config.body_idle_timeout = c._config.body_idle_timeout
		length := x._content_length

		if length == -1 && !http_api.request_body_allowed(request.method) {
			length = 0
		}

		if begun := h1_exchange_begin(&x._h1, c._task, &conn.stream, request, length, config);
		   begun != nil {
			return false, begun
		}

		x._h1._deadline_head = x._head_bound
		x._reused = conn.served > 0
		conn.served += 1
		conn.state, conn.exchange = .Busy, x
		x._state, x._conn = .HTTP1, conn
		return true, {}
	}

	return false, {}
}

client_assign_queued :: proc(c: ^Client) -> bool {
	changed := false
	waiting := 0

	for x in c._exchanges {
		if x._state != .Queued {
			continue
		}

		bound, error := client_assign(c, x)

		if error != nil {
			client_exchange_fail(x, error)
			changed = true
		} else if bound {
			changed = true
		} else {
			waiting += 1
		}
	}

	if waiting > 0 {
		if error := client_dial_more(c); error != nil {
			client_fail_queued(c, error)
			changed = true
		}
	}

	return changed
}

client_dial_more :: proc(c: ^Client) -> Error {
	waiting, dialing, alive, h2 := 0, 0, 0, false

	for x in c._exchanges {
		if x._state == .Queued {
			waiting += 1
		}
	}

	for conn in c._conns {
		#partial switch conn.state {
		case .Dialing:
			dialing += 1
			alive += 1
		case .Idle, .Busy:
			alive += 1
		case .H2:
			if h2_client_open_allowed(&conn.h2) {
				h2 = true
			}
		}
	}

	for waiting > dialing {
		if alive >= c._config.max_connections && client_retry_waiting(c) && client_shed_served(c) {
			alive -= 1
		}

		if c._closing { break }
		if c._cancelled { break }
		if !client_tcp(c) { break }
		if h2 { break }
		if alive >= c._config.max_connections { break }

		if c._dial_retry != {} && !deadline_expired(c._runtime, c._dial_retry) {
			break
		}

		if dialing > 0 && !c._known {
			break
		}

		if error := client_dial(c); error != nil {
			return error
		}

		dialing += 1
		alive += 1
	}

	return {}
}

client_dial :: proc(c: ^Client) -> Error {
	conn, allocation := new(Client_Connection, c._config.allocator)

	if allocation != nil {
		return allocation
	}

	dial := c._config.dial
	dial.deadline = deadline_after(c._runtime, c._config.dial_timeout)
	if options, secure := dial.tls.?; secure {
		options.next_protos = c._alpn[:c._alpn_count]
		dial.tls = options
	}

	if dial.stream.allocator.procedure == nil {
		dial.stream.allocator = c._config.allocator
	}

	if error := dial_begin(&conn.stream, c._task, dial); error != nil {
		free(conn, c._config.allocator)
		return error
	}

	conn.state = .Dialing
	conn.deadline = dial.deadline
	if _, error := append(&c._conns, conn); error != nil {
		stream_abort(&conn.stream)
		stream_destroy(&conn.stream)
		free(conn, c._config.allocator)
		return error
	}

	return {}
}

client_dial_step :: proc(
	c: ^Client,
	conn: ^Client_Connection,
) -> (
	result: Resume_Result,
	finished: bool,
) {
	error := dial_finish(&conn.stream)

	if error == .Pending {
		waited := stream_wait(&conn.stream, false, false, {})

		switch waited {
		case .Pending:
			return .Waiting, false
		case nil:
			return .Yield, false
		}

		error = waited
	}

	if error == nil {
		client_dial_succeeded(c)
		if c._config.max_connection_duration > 0 {
			conn.aged_at = deadline_after(c._runtime, c._config.max_connection_duration)
		}

		if conn.stream.protocol == ALPN_H2 || client_prior_knowledge(c) {
			config := c._config.http2
			config.body_idle_timeout = c._config.body_idle_timeout
			if config.allocator.procedure == nil {
				config.allocator = c._config.allocator
			}

			error = h2_client_begin(&conn.h2, c._task, &conn.stream, config)
			if error == nil {
				conn.state = .H2
				return .Yield, true
			}

		} else if .HTTP1 in c._config.protocols {
			conn.state = .Idle
			return .Yield, true
		} else {
			error = .Unsupported_Operation
		}
	}

	tls := stream_tls_failure(&conn.stream)
	stream_abort(&conn.stream)
	conn.state = .Quiesce
	client_dial_failed(c, conn, error, tls)

	return .Yield, true
}

client_dial_succeeded :: proc(c: ^Client) {
	c._known = true
	c._dial_failures, c._dial_retry = 0, {}
	c._dial_tls = nil
}

client_dial_failed :: proc(c: ^Client, conn: ^Client_Connection, error: Error, tls: TLS_Error) {
	c._dial_failures += 1
	others := false

	for other in c._conns {
		if other == conn {
			continue
		}

		#partial switch other.state {
		case .Dialing, .Idle, .Busy:
			others = true
		case .H2:
			if h2_client_open_allowed(&other.h2) {
				others = true
			}
		}
	}

	if !others {
		client_fail_queued(c, error, tls)
		c._dial_retry = {}
		return
	}

	if tls != nil {
		c._dial_tls = tls
	}

	pause := CLIENT_DIAL_RETRY

	for _ in 1 ..< min(c._dial_failures, 8) {
		pause *= 2
	}

	c._dial_retry = deadline_after(c._runtime, min(pause, CLIENT_DIAL_RETRY_MAX))
}

client_aged :: proc(c: ^Client, conn: ^Client_Connection) -> bool {
	return conn.aged_at != {} && deadline_expired(c._runtime, conn.aged_at)
}

client_retire_aged :: proc(c: ^Client) -> bool {
	changed := false

	for conn in c._conns {
		if conn.aged_at == {} || conn.retired {
			continue
		}

		if !client_aged(c, conn) {
			if sleep_until_earlier(c._runtime, conn.aged_at) == nil {
				changed = true
			}

			continue
		}

		#partial switch conn.state {
		case .Idle:
			conn.retired = true
			client_connection_close(c, conn, true)
			changed = true
		case .Busy:
			conn.retired = true
		case .H2:
			conn.retired = true
			_ = h2_client_shutdown(&conn.h2, {})
			changed = true
		}
	}

	return changed
}

client_retry_waiting :: proc(c: ^Client) -> bool {
	for x in c._exchanges {
		if x._state == .Queued && x._retried {
			return true
		}
	}

	return false
}

client_shed_served :: proc(c: ^Client) -> bool {
	for conn in c._conns {
		if conn.state == .Idle && conn.served > 0 {
			client_connection_close(c, conn, true)
			return true
		}
	}

	return false
}

client_queue_full :: proc(c: ^Client) -> bool {
	queued := 0

	for x in c._exchanges {
		if x._state == .Queued {
			queued += 1
		}
	}

	return queued > c._config.max_queued
}

client_waiting :: proc(c: ^Client) -> bool {
	for x in c._exchanges {
		if x._state == .Queued {
			return true
		}
	}

	return false
}

client_fail_queued :: proc(c: ^Client, error: Error, tls: TLS_Error = nil) {
	for x in c._exchanges {
		if x._state == .Queued {
			if x._error == nil && x._failure.tls == nil {
				x._failure.tls = tls
			}

			client_exchange_fail(x, error)
		}
	}
}

client_stale :: proc(conn: ^Client_Connection) -> bool {
	probe, error := probe_stream(conn.stream._socket)

	return error != nil || probe != .Empty
}

client_h1_wait :: proc(c: ^Client, x: ^Client_Exchange) -> Resume_Result {
	h1 := &x._h1

	if x._replay {
		error := h1_exchange_finish(h1)

		if error != .Pending {
			x._replay = false
			c._changed = true
		}
	}

	if !h1_exchange_valid(h1) || h1._error != nil {
		return .Waiting
	}

	complete := h1._have_head && h1._body_done && (!h1._decoding || h1._decoded_done)
	sending := !h1._request_finished && !h1._early
	idle := sending && !h1._want_read && !h1._want_write && h1._out_at == h1._out_used

	if complete || (idle && !h1_exchange_body_pending(h1)) {
		return .Waiting
	}

	error := h1_exchange_wait(h1)

	switch error {
	case .Pending:
		return .Waiting
	case nil:
		return .Yield
	}

	h1_exchange_fail(h1, error, h1_io_failure(error))
	c._changed = true

	return .Yield
}

client_connection_step :: proc(
	c: ^Client,
	conn: ^Client_Connection,
) -> (
	result: Resume_Result,
	gone: bool,
) {
	switch conn.state {
	case .Dialing, .Idle, .Busy:
		return .Waiting, false
	case .H2:
		step := h2_client_resume(&conn.h2)

		if step == .Done {
			for x in c._exchanges {
				if x._conn == conn {
					x._conn = nil
				}
			}

			return .Yield, true
		}

		return step, false
	case .Closing:
		error := stream_close(&conn.stream, conn.deadline)

		if error == .Pending {
			waited, failed := server_stream_wait(c._runtime, &conn.stream)

			if failed == nil {
				return waited, false
			}

			stream_abort(&conn.stream)
		}

		conn.state = .Quiesce
		fallthrough
	case .Quiesce:
		torn := stream_teardown(&conn.stream)

		if torn == .Done {
			return .Yield, true
		}

		return torn, false
	}

	return .Waiting, false
}

client_connection_close :: proc(c: ^Client, conn: ^Client_Connection, linger: bool) {
	conn.exchange = nil
	if linger {
		conn.state = .Closing
		conn.deadline = deadline_after(c._runtime, CLIENT_CLOSE_TIMEOUT)
	} else {
		stream_abort(&conn.stream)
		conn.state = .Quiesce
	}

	c._changed = true
}

client_connection_free :: proc(c: ^Client, conn: ^Client_Connection) {
	h2_client_destroy(&conn.h2)
	stream_destroy(&conn.stream)
	free(conn, c._config.allocator)
}

Idle_Clock :: struct {
	account: http.Rate_Account,
	limit:   time.Duration,
	armed:   bool,
}

idle_clock_arm :: proc(c: ^Idle_Clock, r: ^Runtime, limit: time.Duration) {
	if c.armed {
		return
	}

	c^ = { limit = limit, armed = true }
	http.rate_begin(&c.account, 0, 0)
	http.rate_tick(&c.account, deadline_after(r, 0).at, true)
}

idle_clock_stop :: proc(c: ^Idle_Clock) {
	c^ = {}
}

idle_clock_expired :: proc(c: ^Idle_Clock, r: ^Runtime) -> bool {
	if !c.armed {
		return false
	}

	http.rate_tick(&c.account, deadline_after(r, 0).at, true)
	return c.account.charged >= c.limit
}

idle_clock_deadline :: proc(c: ^Idle_Clock, r: ^Runtime) -> Deadline {
	if !c.armed {
		return {}
	}

	return deadline_after(
		r,
		max(min(c.limit - c.account.charged, http.RATE_TICK), time.Millisecond),
	)
}
