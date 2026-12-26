package async

import "base:runtime"
import "base:sanitizer"
import "budget"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import http "http"
import http3 "http/v3"
import "owned"
import "quic"

@(test)
h3_listen_config_resolves_defaults :: proc(t: ^testing.T) {
	store := (^Certificate)(uintptr(8))
	certs := []^Certificate{store}
	endpoint := net.Endpoint{net.IP4_Loopback, 0}
	live, valid := h3_listen_config_resolve({endpoint = endpoint, certificates = certs})
	testing.expect(t, valid, "endpoint and certificates suffice")
	want := http3.listener_config_default()
	testing.expect_value(t, live.max_connections, want.max_connections)
	testing.expect_value(t, live.max_request_fields, want.max_request_fields)
	testing.expect_value(t, live.max_request_field_bytes, want.max_request_field_bytes)
	testing.expect_value(t, live.idle, want.idle)
	testing.expect_value(t, live.handshake_timeout, want.handshake_timeout)
	testing.expect_value(t, live.request_timeout, want.request_timeout)
	testing.expect_value(t, H3_DEFAULT_TIMEOUT, want.request_timeout)
	testing.expect_value(t, live.max_connections, H3_DEFAULT_CONNECTIONS)
	testing.expect_value(t, live.max_request_body, H3_DEFAULT_REQUEST_BODY_BYTES)
	testing.expect_value(t, H3_DEFAULT_REQUEST_BODY_BYTES, http.DEFAULT_MAX_BODY_SIZE)
	testing.expect_value(t, live.receive_buffer_bytes, 0)
	testing.expect_value(t, http3.listener_receive_buffer(live), H3_DEFAULT_RECEIVE_BUFFER_BYTES)
	testing.expect_value(t, H3_DEFAULT_RECEIVE_BUFFER_BYTES, 4 * 1024 * 1024)
	testing.expect(t, live.endpoint == endpoint && len(live.certificates) == 1 && live.certificates[0] == store)
	testing.expect(t, live.on_request == nil && live.early_request_policy == nil, "the facade installs its callbacks at begin")

	live, valid = h3_listen_config_resolve(
		{
			endpoint = endpoint,
			certificates = certs,
			idle = {timeout = 5 * time.Second},
			handshake_timeout = 2 * time.Second,
			request_timeout = 3 * time.Second,
			max_connections = 8,
			max_connections_per_address = 2,
			retry_above = 4,
			max_request_body_bytes = 1 << 20,
			max_request_fields = 64,
			max_request_field_bytes = 8192,
			qpack = {table_capacity = 4096, blocked_streams = 8},
			ecn = true,
			enable_connect_protocol = true,
			no_continue = true,
			receive_buffer_bytes = 1 << 20,
			request_idle_timeout = 7 * time.Second,
			response_min_rate = 2048,
			response_rate_grace = 3 * time.Second,
			body_min_rate = 4096,
			body_rate_grace = 5 * time.Second,
		},
	)
	testing.expect(t, valid)
	testing.expect_value(t, live.receive_buffer_bytes, 1 << 20)
	testing.expect_value(t, live.request_idle_timeout, 7 * time.Second)
	testing.expect(t, live.response_min_rate == 2048 && live.response_rate_grace == 3 * time.Second)
	testing.expect(t, live.body_min_rate == 4096 && live.body_rate_grace == 5 * time.Second)
	testing.expect_value(t, H3_DEFAULT_RESPONSE_MIN_RATE, 500)
	testing.expect_value(t, H3_DEFAULT_RESPONSE_RATE_GRACE, 20 * time.Second)
	testing.expect_value(t, H3_DEFAULT_BODY_MIN_RATE, 500)
	testing.expect_value(t, H3_DEFAULT_BODY_RATE_GRACE, 20 * time.Second)
	testing.expect(t, live.idle.timeout == 5 * time.Second && live.handshake_timeout == 2 * time.Second && live.request_timeout == 3 * time.Second)
	testing.expect(t, live.max_connections == 8 && live.max_connections_per_address == 2 && live.retry_above == 4)
	testing.expect(t, live.max_request_body == 1 << 20 && live.max_request_fields == 64 && live.max_request_field_bytes == 8192)
	testing.expect(t, live.qpack.table_capacity == 4096 && live.ecn && live.enable_connect_protocol)
	testing.expect(t, live.no_continue, "no_continue reaches the capsule")
	live, valid = h3_listen_config_resolve({endpoint = endpoint, certificates = certs, receive_buffer_bytes = H3_RECEIVE_BUFFER_OFF})
	testing.expect(t, valid, "the receive buffer left to the system")
	testing.expect_value(t, http3.listener_receive_buffer(live), 0)
	testing.expect_value(t, live.max_request_streams, H3_DEFAULT_REQUEST_STREAMS)
	testing.expect_value(t, H3_DEFAULT_REQUEST_STREAMS, 100)
	live, valid = h3_listen_config_resolve({endpoint = endpoint, certificates = certs, max_request_streams = H3_MAX_REQUEST_STREAMS})
	testing.expect(t, valid && live.max_request_streams == H3_MAX_REQUEST_STREAMS, "the largest request stream limit")

	for bad in ([]H3_Server_Config {
			{endpoint = endpoint},
			{certificates = certs},
			{endpoint = endpoint, certificates = certs, max_connections = 1 << 20 + 1},
			{endpoint = endpoint, certificates = certs, max_connections = -1},
			{endpoint = endpoint, certificates = certs, request_timeout = -time.Second},
			{endpoint = endpoint, certificates = certs, handshake_timeout = -time.Second},
			{endpoint = endpoint, certificates = certs, max_request_body_bytes = -1},
			{endpoint = endpoint, certificates = certs, max_request_body_bytes = http.MAX_BODY_SIZE + 1},
			{endpoint = endpoint, certificates = certs, max_request_fields = 1000},
			{endpoint = endpoint, certificates = certs, idle = {timeout = time.Second, disable = true}},
			{endpoint = {net.IP4_Loopback, 70000}, certificates = certs},
			{endpoint = endpoint, certificates = certs, receive_buffer_bytes = -2},
			{endpoint = endpoint, certificates = certs, receive_buffer_bytes = H3_MAX_RECEIVE_BUFFER_BYTES + 1},
			{endpoint = endpoint, certificates = certs, response_rate_grace = -time.Second},
			{endpoint = endpoint, certificates = certs, body_rate_grace = -time.Second},
			{endpoint = endpoint, certificates = certs, max_connection_duration = -time.Second},
			{endpoint = endpoint, certificates = certs, max_request_streams = -1},
			{endpoint = endpoint, certificates = certs, max_request_streams = H3_MAX_REQUEST_STREAMS + 1},
		}) {
		_, refused := h3_listen_config_resolve(bad)
		testing.expectf(t, !refused, "refused: %v", bad)
	}
}

@(test)
h3_response_fields_filter_and_check :: proc(t: ^testing.T) {
	fields: [8]http3.Field
	names: [128]u8
	headers := []http.Header {
		{"Content-Type", "text/plain"},
		{"Connection", "close"},
		{"Content-Length", "99"},
		{"X-Trace", "a b"},
		{":status", "500"},
	}
	count, ok := h3_response_fields(fields[:], names[:], headers, 12, .OK, "GET", true)
	testing.expect(t, ok)
	testing.expect_value(t, count, 3)
	testing.expect(t, fields[0].name == "content-type" && fields[0].value == "text/plain")
	testing.expect(t, fields[1].name == "x-trace" && fields[1].value == "a b")
	testing.expect(t, fields[2].name == "content-length" && fields[2].value == "12")
	for field in fields[:count] {
		at := uintptr(raw_data(field.value))
		testing.expect(t, at >= uintptr(&names[0]) && at < uintptr(&names[0]) + uintptr(len(names)),"the value lies in names")
	}

	count, ok = h3_response_fields(fields[:], names[:], headers[:1], 12, .No_Content, "GET", true)
	testing.expect(t, ok && count == 1, "no content-length on a 204")
	count, ok = h3_response_fields(fields[:], names[:], headers[:1], 12, .OK, "HEAD", true)
	testing.expect(t, ok && count == 2, "HEAD keeps the length of the body it does not carry")
	count, ok = h3_response_fields(fields[:], names[:], headers[:1], -1, .OK, "GET", true)
	testing.expect(t, ok && count == 1, "no length without one")
	count, ok = h3_response_fields(fields[:], names[:], headers[:1], 12, .OK, "", false)
	testing.expect(t, ok && count == 1, "a tunnel head takes no length")

	for bad in ([]http.Header{{"bad name", "x"}, {"x-ok", "line\r\nbreak"}, {"", "x"}, {"x-nul", "a\x00b"}}) {
		_, refused := h3_response_fields(fields[:], names[:], []http.Header{bad}, -1, .OK, "GET", true)
		testing.expectf(t, !refused, "refused %q: %q", bad.name, bad.value)
	}
	many: [9]http.Header
	for &header in many {
		header = {"x-many", "1"}
	}
	_, ok = h3_response_fields(fields[:], names[:], many[:], -1, .OK, "GET", true)
	testing.expect(t, !ok, "more fields than fit")
	_, ok = h3_response_fields(fields[:], names[:20], headers[:1], -1, .OK, "GET", true)
	testing.expect(t, !ok, "a value past the room in names")
}

@(test)
h3_response_fields_trim_padded_values :: proc(t: ^testing.T) {
	fields: [8]http3.Field
	names: [128]u8
	headers := []http.Header{{"X-A", " a"}, {"X-B", "b\t"}, {"X-C", " \tc d\t "}, {"X-E", " "}}
	count, ok := h3_response_fields(fields[:], names[:], headers, 3, .OK, "GET", true)
	testing.expect(t, ok)
	testing.expect_value(t, count, 5)
	for want, i in ([]string{"a", "b", "c d", ""}) {
		testing.expectf(t, fields[i].value == want, "%s sent as %q", fields[i].name, fields[i].value)
	}
	section: [6]http3.Field
	section[0] = {":status", "200", false}
	copy(section[1:], fields[:count])
	checked, _ := http3.section_check(section[:count + 1], .Response)
	testing.expect_value(t, checked, nil)
	for bad in ([]string{" a\r\n", "\x00 ", " \x7f"}) {
		_, refused := h3_response_fields(fields[:], names[:], []http.Header{{"x-a", bad}}, -1, .OK, "GET", true)
		testing.expectf(t, !refused, "refused %q", bad)
	}
}

@(test)
h3_record_fields_bound_their_copy :: proc(t: ^testing.T) {
	l: H3_Server
	l._config.allocator = context.allocator
	h3_test_record_blocks(&l)
	defer budget.block_pool_destroy(&l._blocks)
	rec := h3_record_new(&l)
	rec.listener = &l
	defer h3_record_arena_free(rec)
	short := strings.repeat("a", 6000)
	defer delete(short)
	fits := []http.Header{{"x", short}}
	testing.expect_value(t, h3_record_fields(rec, fits, -1, .OK, "", false), nil)
	testing.expect(t, len(rec.fields) == 1 && rec.fields[0].value == short)
	testing.expect(t, raw_data(rec.fields[0].value) != raw_data(short), "the value is copied")
	kept := rec.fields
	long := strings.repeat("a", http.MAX_HEADER_SIZE - 1)
	defer delete(long)
	over := []http.Header{{"xy", long}}
	testing.expect_value(t, h3_record_fields(rec, over, -1, .OK, "", false), .Capacity)
	testing.expect(t, raw_data(rec.fields) == raw_data(kept) && len(rec.fields) == 1, "the record is unchanged")
}

@(test)
h3_record_fields_refuses_a_section_past_the_block :: proc(t: ^testing.T) {
	l: H3_Server
	l._config.allocator = context.allocator
	h3_test_record_blocks(&l)
	defer budget.block_pool_destroy(&l._blocks)
	rec := h3_record_new(&l)
	rec.listener = &l
	defer h3_record_arena_free(rec)
	under := strings.repeat("v", http3.RESPONSE_BLOCK_BYTES - 70)
	defer delete(under)
	testing.expect_value(t, h3_response_block_bound({{"x", under, false}}), http3.RESPONSE_BLOCK_BYTES)
	testing.expect_value(t, h3_record_fields(rec, {{"x", under}}, -1, .OK, "", false), nil)
	kept := rec.fields
	over := strings.repeat("v", http3.RESPONSE_BLOCK_BYTES - 69)
	defer delete(over)
	testing.expect_value(t, h3_record_fields(rec, {{"x", over}}, -1, .OK, "", false), .Capacity)
	testing.expect(t, raw_data(rec.fields) == raw_data(kept) && rec.fields[0].value == under, "the record is unchanged")
}

@(test)
h3_calls_refuse_a_listener_that_never_began :: proc(t: ^testing.T) {
	l: H3_Server
	_, error := h3_request_read(&l, {}, nil)
	testing.expect_value(t, error, .Not_Initialized)
	x: Exchange_Body
	testing.expect_value(t, h3_respond(&l, {}, &x), .Not_Initialized)
	_, error = h3_request_defer(&l, {})
	testing.expect_value(t, error, .Not_Initialized)
	tunnel: H3_Server_Tunnel
	_, error = h3_tunnel_read(&tunnel, nil)
	testing.expect_value(t, error, .Not_Initialized)
	_, error = h3_tunnel_write(&tunnel, nil)
	testing.expect_value(t, error, .Not_Initialized)
	testing.expect_value(t, h3_tunnel_finish(&tunnel), .Not_Initialized)
	bytes, fin := h3_tunnel_readable(&tunnel)
	testing.expect(t, bytes == 0 && !fin)
	testing.expect_value(t, h3_tunnel_writable(&tunnel), 0)
	h3_tunnel_reset(&tunnel, 0x10c)
	h3_tunnel_attach(&tunnel, nil, nil)
	testing.expect_value(t, h3_server_port(&l), 0)
	testing.expect_value(t, h3_server_resume(&l), Resume_Result.Done)
	h3_server_wake(&l)
	testing.expect_value(t, h3_server_cancel(&l), Resume_Result.Done)
	h3_server_destroy(&l)
	testing.expect(t, h3_request_trailers(&l, {}) == nil)

	handler := proc(_: ^H3_Server, _: ^H3_Request, _: rawptr) -> Resume_Result {return .Done}
	testing.expect_value(t, h3_server_begin(nil, nil, {}, handler, nil), General_Error.Invalid_Config)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
	defer destroy(&r)
	task: Task
	task.runtime = &r
	testing.expect_value(t, h3_server_begin(&l, &task, {}, nil, nil), General_Error.Invalid_Config)
	testing.expect_value(t, h3_server_begin(&l, &task, {}, handler, nil), .Wrong_Task)
	testing.expect(t, l._self == nil, "nothing kept")
}

@(test)
h3_response_min_rate_reaches_the_capsule :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	l._handler = proc(_: ^H3_Server, _: ^H3_Request, _: rawptr) -> Resume_Result {return .Waiting}
	rec := new(H3_Record)
	defer free(rec)
	rec.listener = &l
	rec.answered = true
	rec.status = .OK
	rec.rate_override = -1
	x: Exchange_Body
	x.state = .Producing
	rec.exchange = &x
	r: http3.Server_Request
	r.user_data = rec
	response: http3.Server_Response
	testing.expect_value(t, h3_on_request(&l, &r, &response), http3.Response_Status.Ready)
	testing.expect_value(t, r.response_min_rate, -1)
	testing.expect_value(t, response.status, .OK)
}

@(test)
h3_handlers_per_connection_stay_within_the_stream_limit :: proc(t: ^testing.T) {
	starts := 0
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	h3_test_record_blocks(&l)
	testing.expect(t, h3_handler_table_init(&l._handlers, 8, l._config.allocator) == nil)
	defer budget.block_pool_destroy(&l._blocks)
	testing.expect_value(t, h3_request_streams(l._config), 100)
	l._config.max_request_streams = 5
	limit :: 5
	l._user = &starts
	l._handler = proc(_: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result {
		if request.user == nil {
			(cast(^int)user)^ += 1
			request.user = user
		}
		return .Waiting
	}
	l._records = make([dynamic]^H3_Record)
	defer {
		for len(l._records) > 0 {
			h3_record_free(&l, l._records[0])
		}
		testing.expect_value(t, l._handlers.used, 0)
		delete(l._records)
		h3_handler_table_destroy(&l._handlers, context.allocator)
	}
	requests := make([]http3.Server_Request, limit + 2)
	defer delete(requests)
	response: http3.Server_Response
	for &r, i in requests {
		r.connection = 7
		if i == len(requests) - 1 {
			r.connection = 8
		}
		testing.expect_value(t, h3_on_request(&l, &r, &response), http3.Response_Status.Pending)
	}
	testing.expect_value(t, starts, limit + 1)
	testing.expect_value(t, h3_connection_handlers(&l, 7), limit)
	testing.expect_value(t, h3_connection_handlers_scan(&l, 7), limit)
	testing.expect_value(t, h3_connection_handlers(&l, 8), h3_connection_handlers_scan(&l, 8))
	waiting := &requests[limit]
	testing.expect(t, waiting.user_data == nil, "the request past the limit has no record")
	first := &requests[0]
	h3_on_release(&l, first)
	testing.expect_value(t, h3_on_request(&l, waiting, &response), http3.Response_Status.Pending)
	testing.expect(t, waiting.user_data == nil, "a reset request whose handler still runs keeps its place")
	l._handler = proc(_: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
		return .Done if request.closed else .Waiting
	}
	testing.expect(t, h3_run_changed(&l))
	l._handler = proc(_: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result {
		if request.user == nil {
			(cast(^int)user)^ += 1
			request.user = user
		}
		return .Waiting
	}
	testing.expect_value(t, h3_connection_handlers(&l, 7), limit - 1)
	testing.expect_value(t, h3_connection_handlers_scan(&l, 7), limit - 1)
	testing.expect_value(t, h3_on_request(&l, waiting, &response), http3.Response_Status.Pending)
	testing.expect(t, waiting.user_data != nil, "the waiting request started")
	testing.expect_value(t, starts, limit + 2)
	testing.expect_value(t, h3_connection_handlers(&l, 7), h3_connection_handlers_scan(&l, 7))
}

@(test)
h3_server_stop_closes_and_frees_every_record :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	context.allocator = allocator

	closed := 0
	l: H3_Server
	l._self = &l
	l._config.allocator = allocator
	l._user = &closed
	l._handler = proc(_: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result {
		if request.closed {
			(cast(^int)user)^ += 1
			return .Done
		}
		return .Waiting
	}
	l._records = make([dynamic]^H3_Record, allocator)
	h3_test_record_blocks(&l)
	testing.expect(t, h3_handler_table_init(&l._handlers, 8, l._config.allocator) == nil)
	COUNT :: 5
	requests: [COUNT]http3.Server_Request
	response: http3.Server_Response
	for &r, i in requests {
		r.connection = u64(i + 1)
		r.method, r.target, r.authority, r.scheme = "GET", "/x", "synthetic.invalid", "https"
		testing.expect_value(t, h3_on_request(&l, &r, &response), http3.Response_Status.Pending)
	}
	testing.expect_value(t, len(l._records), COUNT)

	h3_server_stop(&l)
	testing.expect_value(t, closed, COUNT)
	testing.expect_value(t, len(l._records), 0)
	delete(l._records)
	h3_handler_table_destroy(&l._handlers, context.allocator)
	budget.block_pool_destroy(&l._blocks)
	testing.expect_value(t, track.current_memory_allocated, 0)
}

H3_Early_Probe :: struct {
	calls, accepted: int,
	method, path:    rawptr,
	early:           bool,
}

@(test)
h3_early_policy_allocates_nothing :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)

	probe: H3_Early_Probe
	l: H3_Server
	l._self = &l
	l._config.allocator = allocator
		l._config.early_user = &probe
	l._config.early = proc(request: ^H3_Request, user: rawptr) -> bool {
		p := cast(^H3_Early_Probe)user
		p.calls += 1
		p.method, p.path = raw_data(request.method), raw_data(request.path)
		p.early = request.early && request.id == {} && request.user == nil
		if p.calls % 2 == 0 {
			p.accepted += 1
			return true
		}
		return false
	}
	r := http3.Server_Request {
		method    = "GET",
		target    = "/early",
		authority = "synthetic.invalid",
		scheme    = "https",
		early     = true,
	}

	context.allocator = allocator
	for i in 0 ..< 1000 {
		accepted := h3_on_early(&l, &r)
		testing.expect(t, accepted == (i % 2 == 1))
	}
	testing.expect_value(t, probe.calls, 1000)
	testing.expect_value(t, probe.accepted, 500)
	testing.expect(t, probe.method == raw_data(r.method) && probe.path == raw_data(r.target), "the view borrows the capsule's strings")
	testing.expect(t, probe.early, "an early view with no id")
	testing.expect_value(t, len(l._records), 0)
	testing.expect(t, r.user_data == nil, "no record attached to the request")
	testing.expect_value(t, track.total_allocation_count, 0)
	testing.expect_value(t, track.current_memory_allocated, 0)
}

H3_End_Mode :: enum {
	Cancel,
	Fail,
}

H3_End_Probe :: struct {
	x:         Exchange_Body,
	mode:      H3_End_Mode,
	answer_at: int,
	end_at:    int,
	runs:      int,
	respond:   Error,
	ended:     bool,
	lo, hi:    uintptr,
}

H3_END_NOTE :: "a value the exchange copies into its head storage"

h3_end_handler :: proc(l: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result {
	c := cast(^H3_End_Probe)user
	if request.closed {
		return .Done
	}
	c.runs += 1
	if c.runs == c.answer_at {
		headers := []http.Header{{"X-Note", H3_END_NOTE}}
		if exchange_init(&c.x, .GET) == nil &&
		   exchange_respond(&c.x, {status = .OK, headers = headers, content_length = 4}) == nil {
			c.lo = uintptr(raw_data(c.x._head_storage))
			c.hi = c.lo + uintptr(len(c.x._head_storage))
			c.respond = h3_respond(l, request.id, &c.x)
		}
	}
	if c.runs == c.end_at {
		switch c.mode {
		case .Cancel:
			c.ended = exchange_cancel(&c.x)
		case .Fail:
			c.ended = exchange_fail(&c.x, .Invalid_Content_Length)
		}
	}

	return .Waiting
}

h3_bare_listener :: proc(l: ^H3_Server, p: ^Wait_Probe, user: rawptr, handler: H3_Handler) {
	l._self = l
	l._task = &p.task
	l._config.allocator = context.allocator
	l._handler = handler
	l._user = user
	l._records = make([dynamic]^H3_Record)
	h3_test_record_blocks(l)
	assert(h3_handler_table_init(&l._handlers, 8, context.allocator) == nil)
}

h3_bare_listener_free :: proc(l: ^H3_Server) {
	for len(l._records) > 0 {
		h3_record_free(l, l._records[0])
	}
	delete(l._records)
	h3_handler_table_destroy(&l._handlers, context.allocator)
	budget.block_pool_destroy(&l._blocks)
}

h3_answer_then_end :: proc(p: ^Wait_Probe, mode: H3_End_Mode, later: bool) {
	t := p.t
	c := new(H3_End_Probe)
	defer free(c)
	c.mode = mode
	c.answer_at, c.end_at = 1, 1
	if later {
		c.answer_at, c.end_at = 2, 3
	}
	l := new(H3_Server)
	defer free(l)
	h3_bare_listener(l, p, c, h3_end_handler)
	defer h3_bare_listener_free(l)
	defer exchange_destroy(&c.x)

	r := http3.Server_Request {
		method    = "GET",
		target    = "/x",
		authority = "synthetic.invalid",
		scheme    = "https",
	}
	response: http3.Server_Response
	status := h3_on_request(l, &r, &response)
	rec := cast(^H3_Record)r.user_data
	if !testing.expect(t, rec != nil, "the request has a record") {
		return
	}
	if later {
		testing.expect_value(t, status, http3.Response_Status.Pending)
		rec.dirty = true
		h3_run_changed(l)
		testing.expect(t, rec.answered && c.respond == nil, "answered on the second run")
		rec.dirty = true
		h3_run_changed(l)
		status = h3_on_request(l, &r, &response)
	}
	testing.expect_value(t, c.respond, nil)
	testing.expect(t, c.ended, "the exchange was ended")
	testing.expect_value(t, c.runs, c.end_at)
	testing.expect_value(t, status, http3.Response_Status.Failed)
	testing.expect(t, response.headers == nil, "no head handed to the capsule")
	testing.expect_value(t, len(rec.fields), 2)
	for field in rec.fields {
		for s in ([]string{field.name, field.value}) {
			at := uintptr(raw_data(s))
			testing.expectf(t, at < c.lo || at >= c.hi, "%v: field bytes lie in the exchange's former head storage", mode)
		}
	}
	if len(rec.fields) == 2 {
		value := rec.fields[0].value
		if at := uintptr(raw_data(value)); at < c.lo || at >= c.hi {
			testing.expect(t, rec.fields[0].name == "x-note" && value == H3_END_NOTE)
		}
	}
}

@(test)
h3_answer_then_cancel_resets_without_a_head :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {h3_answer_then_end(p, .Cancel, false)})
}

@(test)
h3_answer_then_fail_resets_without_a_head :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {h3_answer_then_end(p, .Fail, false)})
}

@(test)
h3_cancel_on_a_later_run_resets_without_a_head :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {h3_answer_then_end(p, .Cancel, true)})
}

@(test)
h3_fail_on_a_later_run_resets_without_a_head :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {h3_answer_then_end(p, .Fail, true)})
}

H3_Tunnel_Probe :: struct {
	tunnel: H3_Server_Tunnel,
	accept: Error,
	lo, hi: uintptr,
}

H3_TUNNEL_NOTE :: "a value the caller frees after the call"

@(test)
h3_tunnel_accept_owns_its_header_values :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		c := new(H3_Tunnel_Probe)
		defer free(c)
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, c, proc(l: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result {
			c := cast(^H3_Tunnel_Probe)user
			if request.closed {
				return .Done
			}
			value := make([]u8, len(H3_TUNNEL_NOTE))
			copy(value, H3_TUNNEL_NOTE)
			c.lo = uintptr(raw_data(value))
			c.hi = c.lo + uintptr(len(value))
			c.accept = h3_tunnel_accept(l, request.id, .OK, []http.Header{{"X-Note", string(value)}}, &c.tunnel)
			delete(value)
			return .Waiting
		})
		defer h3_bare_listener_free(l)
		connect := new(http3.Connect_Stream)
		defer free(connect)

		r := http3.Server_Request {
			method    = "CONNECT",
			target    = "/chat",
			authority = "synthetic.invalid",
			scheme    = "https",
			protocol  = "websocket",
			connect   = connect,
		}
		response: http3.Server_Response
		testing.expect_value(t, h3_on_request(l, &r, &response), http3.Response_Status.Ready)
		testing.expect_value(t, c.accept, nil)
		testing.expect_value(t, len(response.headers), 1)
		for field in response.headers {
			at := uintptr(raw_data(field.value))
			if testing.expect(t, at < c.lo || at >= c.hi, "the value lies in the caller's freed buffer") {
				testing.expect(t, field.name == "x-note" && field.value == H3_TUNNEL_NOTE)
			}
		}
	})
}

@(test)
h3_duplicate_keeps_the_system_code :: proc(t: ^testing.T) {
	_, error := h3_duplicate(net.UDP_Socket(-1))
	when ODIN_OS == .Windows {
		testing.expect_value(t, error, .Unsupported)
	} else {
		code, system := error.(Platform_Error)
		testing.expect(t, system && code != .NONE, "the errno is kept")
	}
}

@(test)
h3_record_open_joins_cookie_fields :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	h3_test_record_blocks(&l)
	defer budget.block_pool_destroy(&l._blocks)
	l._records = make([dynamic]^H3_Record)
	defer delete(l._records)
	r := http3.Server_Request {
		method  = "GET",
		target  = "/",
		scheme  = "https",
		headers = {{"cookie", "a=1", true}, {"accept", "*/*", false}, {"cookie", "b=2", true}, {"content-length", "0", false}},
	}
	rec := h3_record_open(&l, &r)
	if !testing.expect(t, rec != nil, "opened") {
		return
	}
	defer h3_record_free(&l, rec)
	want := []http.Header{{"cookie", "a=1; b=2"}, {"accept", "*/*"}, {"content-length", "0"}}
	testing.expect_value(t, len(rec.request.headers), len(want))
	for header, i in rec.request.headers {
		if i < len(want) {
			testing.expect_value(t, header, want[i])
		}
	}
	testing.expect_value(t, rec.request.content_length, 0)
}

@(test)
h3_record_open_survives_a_refused_append :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	h3_test_record_blocks(&l)
	testing.expect(t, h3_handler_table_init(&l._handlers, 8, l._config.allocator) == nil)
	defer budget.block_pool_destroy(&l._blocks)
	state := Fail_Allocator {
		backing = context.allocator,
		fail_at = 1,
	}
	l._records = make([dynamic]^H3_Record, mem.Allocator{fail_allocate, &state})
	defer delete(l._records)
	defer h3_handler_table_destroy(&l._handlers, context.allocator)
	r := http3.Server_Request {
		connection = 7,
		method     = "GET",
		target     = "/",
		scheme     = "https",
		headers    = {{"accept", "*/*", false}},
		trailers   = {{"x-sum", "1", false}},
	}
	rec := h3_record_open(&l, &r)
	testing.expect(t, rec == nil, "a record the list refused is not opened")
	testing.expect_value(t, len(l._records), 0)
	testing.expect_value(t, h3_connection_handlers(&l, 7), 0)
}

@(test)
h3_release_reason_maps_to_the_root_error :: proc(t: ^testing.T) {
	Row :: struct {
		reason:     http3.Release_Reason,
		completed:  bool,
		stopped:    bool,
		cause:      Error,
		reset_sent: bool,
		want:       Error,
	}
	rows := [?]Row {
		{reason = .Completed, completed = true, want = .Handle_Closed},
		{reason = .Peer_Reset, want = .Peer_Reset},
		{reason = .Deadline, want = .Deadline_Exceeded},
		{reason = .Handler, want = .Host_Cancelled},
		{reason = .Local, want = mem.Allocator_Error.Out_Of_Memory},
		{reason = .Malformed, want = protocol_failed()},
		{reason = .Connection, want = net.UDP_Recv_Error.Connection_Refused},
		{reason = .Peer_Closed, want = .EOF},
		{reason = .Peer_Closed, stopped = true, want = .EOF},
		{reason = .Rejected, want = .Host_Cancelled},
		{reason = .Connection, stopped = true, want = .Host_Cancelled},
		{reason = .Connection, stopped = true, cause = .Deadline_Exceeded, want = .Deadline_Exceeded},
		{reason = .Deadline, reset_sent = true, want = .Handle_Closed},
	}
	for row, i in rows {
		l: H3_Server
		l._self = &l
		l._config.allocator = context.allocator
		h3_test_record_blocks(&l)
		defer budget.block_pool_destroy(&l._blocks)
		l._records = make([dynamic]^H3_Record)
		defer delete(l._records)
		r := http3.Server_Request {
			method = "GET",
			target = "/",
			scheme = "https",
		}
		rec := h3_record_open(&l, &r)
		if !testing.expectf(t, rec != nil, "row %d: opened", i) {
			return
		}
		defer h3_record_free(&l, rec)
		r.user_data = rec
		r.completed = row.completed
		r.release_reason = row.reason
		l._stopped = row.stopped
		l._error = row.cause
		rec.reset_sent = row.reset_sent
		h3_on_release(&l, &r)
		testing.expectf(t, rec.request.closed && rec.request.reset == !row.completed, "row %d: closed, reset %v", i, rec.request.reset)
		testing.expect_value(t, h3_record_closed_error(rec), row.want)
	}
}

@(test)
h3_record_open_skips_empty_cookie_crumbs :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	h3_test_record_blocks(&l)
	defer budget.block_pool_destroy(&l._blocks)
	l._records = make([dynamic]^H3_Record)
	defer delete(l._records)
	Case :: struct {
		headers: []http3.Field,
		want:    []http.Header,
	}
	for sample in ([]Case {
			{
				{{"cookie", "a=1", true}, {"cookie", "", true}, {"accept", "*/*", false}, {"cookie", "b=2", true}},
				{{"cookie", "a=1; b=2"}, {"accept", "*/*"}},
			},
			{{{"cookie", "", true}, {"accept", "*/*", false}, {"cookie", "", true}}, {{"accept", "*/*"}}},
		}) {
		r := http3.Server_Request {
			method  = "GET",
			target  = "/",
			scheme  = "https",
			headers = sample.headers,
		}
		rec := h3_record_open(&l, &r)
		if !testing.expect(t, rec != nil, "opened") {
			continue
		}
		testing.expectf(t, len(rec.request.headers) == len(sample.want), "%v from %v", rec.request.headers, sample.headers)
		for header, i in rec.request.headers {
			if i < len(sample.want) {
				testing.expect_value(t, header, sample.want[i])
			}
		}
		h3_record_free(&l, rec)
	}
}

H3_Mark_Probe :: struct {
	live:  ^http3.Live,
	peers: [1]^quic.Server_Conn,
}

H3_MARK_CONNECTION :: 7

h3_mark_probe_open :: proc(l: ^H3_Server, m: ^H3_Mark_Probe) {
	m.live = new(http3.Live)
	m.live.serial = H3_MARK_CONNECTION
	m.peers[0] = &m.live.conn
	l._live.peers = m.peers[:]
}

h3_mark_probe_close :: proc(l: ^H3_Server, m: ^H3_Mark_Probe) {
	l._live.peers = nil
	free(m.live)
}

h3_marked :: proc(l: ^H3_Server, m: ^H3_Mark_Probe) -> bool {
	marked := m.live.marked && l._again
	m.live.marked = false
	l._again = false

	return marked
}

h3_mark_request :: proc(l: ^H3_Server, r: ^http3.Server_Request) -> ^H3_Record {
	r.method = "GET"
	r.target = "/held"
	r.authority = "synthetic.invalid"
	r.scheme = "https"
	r.connection = H3_MARK_CONNECTION
	response: http3.Server_Response
	_ = h3_on_request(l, r, &response)

	return cast(^H3_Record)r.user_data
}

@(test)
h3_answers_mark_their_connection :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		m: H3_Mark_Probe
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, nil, proc(_: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
			return .Done if request.closed else .Waiting
		})
		defer h3_bare_listener_free(l)
		h3_mark_probe_open(l, &m)
		defer h3_mark_probe_close(l, &m)

		r: http3.Server_Request
		rec := h3_mark_request(l, &r)
		if !testing.expect(t, rec != nil, "the request has a record") {
			return
		}
		testing.expect(t, !h3_marked(l, &m), "a handler polled in the capsule's look marks nothing")

		testing.expect_value(t, h3_request_body_min_rate(l, rec.request.id, -1), nil)
		testing.expect_value(t, r.body_min_rate, -1)
		testing.expect_value(t, h3_response_min_rate(l, rec.request.id, -1), nil)
		testing.expect(t, h3_marked(l, &m), "a response rate")

		x: Exchange_Body
		defer exchange_destroy(&x)
		testing.expect(t, exchange_init(&x, .GET) == nil, "init")
		testing.expect(t, exchange_respond(&x, {status = .OK, content_length = 0}) == nil, "head")
		testing.expect_value(t, h3_respond(l, rec.request.id, &x), nil)
		testing.expect(t, h3_marked(l, &m), "an answer")

		connect := new(http3.Connect_Stream)
		defer free(connect)
		tunnel := http3.Server_Request {
			method    = "CONNECT",
			target    = "/chat",
			authority = "synthetic.invalid",
			scheme    = "https",
			protocol  = "websocket",
			connect   = connect,
			connection = H3_MARK_CONNECTION,
		}
		response: http3.Server_Response
		testing.expect_value(t, h3_on_request(l, &tunnel, &response), http3.Response_Status.Pending)
		accepted := cast(^H3_Record)tunnel.user_data
		_ = h3_marked(l, &m)
		view: H3_Server_Tunnel
		testing.expect_value(t, h3_tunnel_accept(l, accepted.request.id, .OK, nil, &view), nil)
		testing.expect(t, h3_marked(l, &m), "a tunnel accepted")
	})
}

H3_Body_Probe :: struct {
	mark:    H3_Mark_Probe,
	slot:    http3.In_Stream,
	octets:  [64]u8,
	x:       Exchange_Body,
	answers: bool,
	respond: Error,
	read:    Error,
	taken:   int,
}

h3_body_probe_open :: proc(l: ^H3_Server, b: ^H3_Body_Probe, body: string) -> ^H3_Record {
	h3_mark_probe_open(l, &b.mark)
	slot := &b.slot
	slot.id = 4
	slot.used, slot.dispatched = true, true
	slot.buf = b.octets[:]
	slot.request.live = b.mark.live
	slot.request_body.length = -1
	refused, _ := http3.stream_frame(&slot.msg, .Client, http3.FRAME_HEADERS)
	slot.msg.final_headers = true
	n, failed := http3.frame_encode(slot.buf, http3.FRAME_DATA, transmute([]u8)body)
	assert(refused == nil && failed == nil)
	slot.contig = n

	return h3_mark_request(l, &slot.request)
}

h3_body_probe_close :: proc(l: ^H3_Server, b: ^H3_Body_Probe) {
	h3_on_release(l, &b.slot.request)
	h3_mark_probe_close(l, &b.mark)
}

h3_body_probe_handler :: proc(l: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result {
	b := cast(^H3_Body_Probe)user

	if request.closed {
		return .Done
	}

	if b.answers {
		assert(exchange_init(&b.x, .POST) == nil)
		assert(exchange_respond(&b.x, {status = .OK, content_length = -1}) == nil)
		b.respond = h3_respond(l, request.id, &b.x)
		buffer: [8]u8
		b.taken, b.read = h3_request_read(l, request.id, buffer[:])
	}

	return .Waiting
}

@(test)
h3_body_reads_outside_the_handler_mark_their_connection :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		b := new(H3_Body_Probe)
		defer free(b)
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, b, h3_body_probe_handler)
		defer h3_bare_listener_free(l)
		rec := h3_body_probe_open(l, b, "abc")
		defer h3_body_probe_close(l, b)
		_ = h3_marked(l, &b.mark)
		buffer: [8]u8

		n, error := h3_request_read(l, rec.request.id, buffer[:])
		testing.expect(t, string(buffer[:n]) == "abc" && error == nil)
		testing.expect(t, h3_marked(l, &b.mark), "octets taken give credit back")

		n, error = h3_request_read(l, rec.request.id, buffer[:])
		testing.expect(t, n == 0 && error == .Pending)
		testing.expect(t, h3_marked(l, &b.mark), "a first wait may owe a 100")
		n, error = h3_request_read(l, rec.request.id, buffer[:])
		testing.expect(t, n == 0 && error == .Pending)
		testing.expect(t, !h3_marked(l, &b.mark), "a wait that goes on marks nothing")

	})
}

@(test)
h3_octets_that_arrive_run_the_handler_once :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		b := new(H3_Body_Probe)
		defer free(b)
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, b, h3_body_probe_handler)
		defer h3_bare_listener_free(l)
		rec := h3_body_probe_open(l, b, "abc")
		defer h3_body_probe_close(l, b)
		rec.dirty = false
		testing.expect(t, !h3_run_changed(l), "nothing arrived")

		h3_on_body(l, &b.slot.request)
		testing.expect(t, h3_run_changed(l), "octets that came before the first read run the handler")
		testing.expect(t, !h3_run_changed(l), "octets it leaves unread do not run it again")

		buffer: [2]u8
		n, error := h3_request_read(l, rec.request.id, buffer[:])
		testing.expect(t, n == 2 && error == nil)
		testing.expect(t, !h3_run_changed(l), "what it left is no arrival")

		h3_on_body(l, &b.slot.request)
		testing.expect(t, h3_run_changed(l), "octets that arrive after a read run the handler")

		h3_on_release(l, &b.slot.request)
		rec.dirty = false
		h3_on_body(l, &b.slot.request)
		testing.expect(t, !rec.dirty, "a released request is told of nothing")
	})
}

@(test)
h3_a_body_refused_after_the_answer_takes_the_answer_back :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		b := new(H3_Body_Probe)
		defer free(b)
		b.answers = true
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, b, h3_body_probe_handler)
		defer h3_bare_listener_free(l)
		defer exchange_destroy(&b.x)
		b.slot.request.method = "POST"
		rec := h3_body_probe_open(l, b, "abc")
		defer h3_body_probe_close(l, b)
		testing.expect(t, b.respond == nil && b.read == nil && b.taken == 3)
		testing.expect(t, rec.exchange == &b.x)
		exchange_destroy(&b.x)
		b.x = {}
		rec.exchange, rec.answered = nil, false

		n, failed := http3.frame_encode(b.slot.buf, http3.FRAME_DATA, transmute([]u8)string("defg"))
		assert(failed == nil)
		b.slot.parsed, b.slot.contig = 0, n
		b.mark.live.config.max_request_body = 6
		response: http3.Server_Response
		testing.expect_value(t, h3_on_request(l, &b.slot.request, &response), http3.Response_Status.Ready)
		testing.expect(t, b.respond == nil && b.read == .Capacity && b.taken == 0)
		testing.expect_value(t, response.status, HTTP_Status.Content_Too_Large)
		testing.expect(t, response.stream.next == nil && response.body == nil && rec.exchange == nil)
		testing.expect_value(t, h3_respond(l, rec.request.id, &b.x), .Capacity)
		testing.expect_value(t, h3_respond_bytes(l, rec.request.id, .OK, nil, nil), .Capacity)

		b.slot.request.completed = true
		h3_on_release(l, &b.slot.request)
		testing.expect(t, rec.request.closed && rec.request.reset && rec.dirty)
		testing.expect_value(t, h3_respond(l, rec.request.id, &b.x), .Capacity)
	})
}

@(test)
h3_handler_runs_mark_their_connection :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		m: H3_Mark_Probe
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, nil, proc(_: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
			return .Done if request.closed || request.path == "/done" else .Waiting
		})
		defer h3_bare_listener_free(l)
		h3_mark_probe_open(l, &m)
		defer h3_mark_probe_close(l, &m)

		r: http3.Server_Request
		rec := h3_mark_request(l, &r)
		if !testing.expect(t, rec != nil, "the request has a record") {
			return
		}
		_ = h3_marked(l, &m)
		testing.expect(t, !h3_run_changed(l), "nothing changed")
		testing.expect(t, !h3_marked(l, &m), "nothing changed, nothing marked")

		rec.dirty = true
		testing.expect(t, h3_run_changed(l), "a changed request's handler runs")
		testing.expect(t, h3_marked(l, &m), "a handler run")

		h3_on_release(l, &r)
		_ = h3_marked(l, &m)
		testing.expect(t, h3_run_changed(l), "the closed run")
		testing.expect_value(t, len(l._records), 0)
		testing.expect(t, h3_marked(l, &m), "a handler finished")

		done: http3.Server_Request
		done.target = "/done"
		done.connection = H3_MARK_CONNECTION
		response: http3.Server_Response
		testing.expect_value(t, h3_on_request(l, &done, &response), http3.Response_Status.Failed)
		testing.expect(t, h3_marked(l, &m), "a handler finished in the capsule's look")

		rec = cast(^H3_Record)done.user_data
		h3_on_release(l, &done)
		_ = h3_marked(l, &m)
		h3_record_free(l, rec)
		testing.expect(t, h3_marked(l, &m), "a record freed")
	})
}

H3_Step_Probe :: struct {
	steps: int,
}

@(test)
h3_tunnel_calls_mark_their_connection :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		m: H3_Mark_Probe
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, nil, proc(l: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
			if request.closed {
				return .Done
			}
			view: H3_Server_Tunnel
			_ = h3_tunnel_accept(l, request.id, .OK, nil, &view)
			return .Waiting
		})
		defer h3_bare_listener_free(l)
		h3_mark_probe_open(l, &m)
		defer h3_mark_probe_close(l, &m)

		transport := new(quic.Connection)
		defer free(transport)
		connect := new(http3.Connect_Stream)
		defer free(connect)
		connect.transport = transport
		r := http3.Server_Request {
			method     = "CONNECT",
			target     = "/chat",
			authority  = "synthetic.invalid",
			scheme     = "https",
			protocol   = "websocket",
			connect    = connect,
			connection = H3_MARK_CONNECTION,
		}
		response: http3.Server_Response
		testing.expect_value(t, h3_on_request(l, &r, &response), http3.Response_Status.Ready)
		rec := cast(^H3_Record)r.user_data
		tunnel := &rec.view
		_ = h3_marked(l, &m)

		buffer: [8]u8
		n, error := h3_tunnel_read(tunnel, buffer[:])
		testing.expect_value(t, error, Error(.Pending))
		testing.expect(t, n == 0 && !h3_marked(l, &m), "a read of nothing")
		connect.input_n = copy(connect.input[:], "abc")
		n, error = h3_tunnel_read(tunnel, buffer[:])
		testing.expectf(t, n == 3 && error == nil, "read %d: %v", n, error)
		testing.expect(t, h3_marked(l, &m), "a read that made room")

		n, error = h3_tunnel_write(tunnel, transmute([]u8)string("abc"))
		testing.expectf(t, n == 3 && error == nil, "wrote %d: %v", n, error)
		testing.expect(t, h3_marked(l, &m), "a write")

		step :: proc(t: ^H3_Server_Tunnel, user: rawptr) -> Resume_Result {
			(cast(^H3_Step_Probe)user).steps += 1
			return .Yield
		}
		steps: H3_Step_Probe
		h3_tunnel_attach(tunnel, step, &steps)
		testing.expect(t, h3_marked(l, &m), "attach")

		rec.step_again = false
		rec.readiness = h3_record_readiness(rec, connect)
		testing.expect_value(t, h3_duplex_resume(rec, connect), http3.Duplex_Status.Pending)
		testing.expect(t, steps.steps == 0 && !h3_marked(l, &m), "no change, no step")
		rec.step_again = true
		testing.expect_value(t, h3_duplex_resume(rec, connect), http3.Duplex_Status.Pending)
		testing.expect_value(t, steps.steps, H3_HANDLER_YIELDS)
		testing.expect(t, h3_marked(l, &m), "a step that yields")

		due := Deadline{at = 1, epoch = 1}
		h3_tunnel_wake_at(tunnel, due)
		testing.expect(t, h3_marked(l, &m), "a wake-up already due")
		testing.expect(t, h3_tunnels_due(l), "the listener finds it due")
		testing.expect(t, h3_marked(l, &m), "a wake-up the listener found due")

		testing.expect_value(t, h3_tunnel_finish(tunnel), nil)
		testing.expect(t, h3_marked(l, &m), "finish")

		connect.transport = nil
		h3_tunnel_reset(tunnel, 0x10c)
		testing.expect(t, h3_marked(l, &m), "reset")
	})
}

@(test)
h3_response_bodies_mark_their_connection :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		m: H3_Mark_Probe
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, nil, proc(_: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
			return .Done if request.closed else .Waiting
		})
		defer h3_bare_listener_free(l)
		h3_mark_probe_open(l, &m)
		defer h3_mark_probe_close(l, &m)

		r: http3.Server_Request
		rec := h3_mark_request(l, &r)
		if !testing.expect(t, rec != nil, "the request has a record") {
			return
		}
		x: Exchange_Body
		defer exchange_destroy(&x)
		testing.expect(t, exchange_init(&x, .GET) == nil, "init")
		testing.expect(t, exchange_respond(&x, {status = .OK, content_length = 3}) == nil, "head")
		testing.expect_value(t, h3_respond(l, rec.request.id, &x), nil)
		response: http3.Server_Response
		testing.expect_value(t, h3_on_request(l, &r, &response), http3.Response_Status.Ready)
		_ = h3_marked(l, &m)

		buffer: [16]u8
		n, status := h3_stream_next(rec, buffer[:])
		testing.expectf(t, n == 0 && status == .Pending, "pulled %d: %v", n, status)
		testing.expect(t, !h3_marked(l, &m), "nothing to pull")
		testing.expect(t, !h3_run_changed(l), "no handler runs")
		testing.expect(t, !h3_marked(l, &m), "the body has not moved")

		chunk, allocated := owned.allocate(3, context.allocator)
		testing.expect(t, allocated == nil, "a chunk")
		copy(chunk.data, "abc")
		testing.expect_value(t, exchange_submit(&x, &chunk), Exchange_Submit_Result.Accepted)
		_ = h3_run_changed(l)
		testing.expect(t, h3_marked(l, &m), "the body moved")
		_ = h3_run_changed(l)
		testing.expect(t, !h3_marked(l, &m), "marked once")

		n, status = h3_stream_next(rec, buffer[:])
		testing.expectf(t, n == 3 && status == .Chunk, "pulled %d: %v", n, status)
		testing.expect(t, h3_marked(l, &m), "a chunk pulled")
	})
}

@(test)
h3_listener_count_is_bounded_by_the_workers :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 3, task_capacity = 4, io_capacity = 0}) == nil)
	defer destroy(&r)

	testing.expect_value(t, h3_listener_count({}, &r), 1)
	testing.expect_value(t, h3_listener_count({listeners = 3}, &r), 3)
	testing.expect_value(t, h3_listener_count({listeners = 4}, &r), 0)
	testing.expect_value(t, h3_listener_count({listeners = -1}, &r), 0)

	when ODIN_OS == .Linux {
		testing.expect_value(t, h3_default_listeners(&r), 3)
	} else {
		testing.expect_value(t, h3_default_listeners(&r), 1)
	}
}

@(test)
h3_forward_refuses_a_listener_that_is_not_running :: proc(t: ^testing.T) {
	first := new(H3_Server)
	defer free(first)
	packet := [4]u8{0x40, 1, 2, 3}

	testing.expect(t, !h3_forward(first, 1, packet[:], {}, nil, {}), "no table yet")

	shards: [3]^H3_Server
	first._first = first
	first._shards = shards[:]
	shards[0] = first
	testing.expect(t, !h3_forward(first, 1, packet[:], {}, nil, {}), "never started")
	testing.expect(t, !h3_forward(first, 2, packet[:], {}, nil, {}), "left")
}

@(test)
h3_address_count_sums_the_other_listeners :: proc(t: ^testing.T) {
	listeners: [3]H3_Server
	shards: [4]^H3_Server
	here := net.Endpoint{net.IP4_Address{10, 0, 0, 1}, 1000}
	there := net.Endpoint{net.IP4_Address{10, 0, 0, 2}, 1000}
	mark := quic.listener_address_mark(here.address)
	conns := make([]quic.Server_Conn, 6)
	defer delete(conns)
	peers := [3][2]net.Endpoint{{here, here}, {here, there}, {here, here}}

	for &l, i in listeners {
		l._first = &listeners[0]
		shards[i] = &l
		quic.listener_table_init(&l._live.ln)

		for from, j in peers[i] {
			c := &conns[2 * i + j]
			c.scid[0] = u8(2 * i + j + 1)
			c.have_peer = true
			c.peer = from
			quic.listener_slot_fill(&l._live.ln, quic.listener_slot_take(&l._live.ln), c)
		}
	}

	defer for &l in listeners {
		quic.listener_table_destroy(&l._live.ln)
	}

	listeners[0]._shards = shards[:]
	testing.expect_value(t, h3_address_count(&listeners[0], mark), 3)
	testing.expect_value(t, h3_address_count(&listeners[1], mark), 4)
	shards[2] = nil
	testing.expect_value(t, h3_address_count(&listeners[0], mark), 1)
}

@(test)
h3_server_stats_from_another_thread :: proc(t: ^testing.T) {
	Probe :: struct {
		l, other:  H3_Server,
		destroyed: bool,
	}
	p := new(Probe)
	defer free(p)
	l := &p.l
	l._self = l
	l._stopped = true
	l._config.allocator = context.allocator
	h3_test_record_blocks(l)
	l._shards = make([]^H3_Server, 2)
	l._shards[0], l._shards[1] = l, &p.other
	l._live.credit = {refused = 1, lent = 20}
	p.other._live.credit = {refused = 2, lent = 30}
	both := H3_Server_Stats{leases_refused = 3, lease_blocks = 50}
	testing.expect_value(t, h3_server_stats(l), both)

	testing.expect(t, any_thread_enter(&l._gate))
	destroyer := thread.create_and_start_with_poly_data(p, proc(p: ^Probe) {
		h3_server_destroy(&p.l)
		sync.atomic_store(&p.destroyed, true)
	})
	for start := time.tick_now(); !sync.atomic_load(&l._gate.closed) && time.tick_since(start) < 2 * time.Second; {
	}
	testing.expect(t, sync.atomic_load(&l._gate.closed), "destroy did not reach the gate")
	testing.expect_value(t, h3_server_stats(l), H3_Server_Stats{})
	time.sleep(GATE_OBSERVATION)
	testing.expect(t, !sync.atomic_load(&p.destroyed), "the destroy waited for the read in progress")
	testing.expect(t, l._shards != nil, "the listeners are there while a read is in progress")
	any_thread_leave(&l._gate)
	thread.join(destroyer)
	thread.destroy(destroyer)
	testing.expect(t, sync.atomic_load(&p.destroyed))
	testing.expect_value(t, h3_server_stats(l), H3_Server_Stats{})
}

@(test)
h3_due_again_sleeps_only_on_a_timer_left_due :: proc(t: ^testing.T) {
	l: H3_Server

	for step in 0 ..< 100 {
		if !testing.expectf(t, h3_due_again(&l, i64(1000 + step * 30)), "resume %d", step) {
			return
		}
	}

	for step in 0 ..< H3_DUE_YIELDS {
		testing.expectf(t, h3_due_again(&l, 5000), "a timer left due, resume %d", step)
	}

	testing.expect(t, !h3_due_again(&l, 5000), "the same timer still due: sleep")
	testing.expect(t, h3_due_again(&l, 5100), "a later timer: step again")
}

@(test)
h3_thread_buffers_release_frees_the_scratch_and_the_batch :: proc(t: ^testing.T) {
	http3.handshake_preview = make([]u8, 16, runtime.heap_allocator())
	buffer := quic.scratch_take()
	testing.expect(t, buffer != nil)
	quic.scratch_give(buffer)
	testing.expect(t, http3.udp_batch_take() != nil)
	h3_thread_buffers_release()
	h3_thread_buffers_release()

	for b in quic.thread_scratch.buffers {
		testing.expect(t, b == nil)
	}

	testing.expect(t, http3.udp_batch == nil)
	testing.expect(t, http3.handshake_preview == nil)
}

@(test)
h3_wake_marks_only_connections_with_requests :: proc(t: ^testing.T) {
	l := new(H3_Server)
	defer free(l)
	s := &l._live
	quic.listener_table_init(&s.ln)
	defer quic.listener_table_destroy(&s.ln)
	s.scheduled = true
	s.ready = make([dynamic]i32)
	s.serving = make([dynamic]i32)
	s.due = make([dynamic]http3.Server_Due)
	s.by_serial = make(map[u64]int)
	defer {
		delete(s.ready)
		delete(s.serving)
		delete(s.queued)
		delete(s.due)
		delete(s.by_serial)
	}
	assert(http3.server_grow(s, 16))
	lives: [3]^http3.Live

	for &p, i in lives {
		p = new(http3.Live)
		p.conn.user = p
		p.conn.scid[0] = u8(i + 1)
		p.server = s
		p.serial = u64(100 + i)
		at := quic.listener_slot_take(&s.ln)
		quic.listener_slot_fill(&s.ln, at, &p.conn)
		s.by_serial[p.serial] = at
		p.next_due_us = max(i64)
		http3.server_due_push(s, p)
	}

	defer for p in lives {
		free(p)
	}

	rec := new(H3_Record)
	defer free(rec)
	rec.listener = l
	rec.connection = lives[1].serial
	l._records = make([dynamic]^H3_Record)
	defer delete(l._records)
	append(&l._records, rec)
	l._wake = true
	quic.listener_table_visits = 0
	h3_take_wake(l)
	testing.expect_value(t, quic.listener_table_visits, 0)
	testing.expect(t, lives[1].marked, "the connection with a request is marked")
	testing.expect(t, !lives[0].marked && !lives[2].marked, "idle connections are not")
	testing.expect_value(t, len(s.ready), 1)
}

@(test)
h3_request_refused_503_when_no_record_block_is_left :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	testing.expect(t, h3_handler_table_init(&l._handlers, 8, l._config.allocator) == nil)
	l._handler = proc(_: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
		return .Waiting
	}
	region, failed := mem.alloc_bytes(REQUEST_BLOCK_BYTES, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	defer mem.free_bytes(region)
	defer sanitizer.address_unpoison(region)
	fixed := budget.block_pool_init_fixed(&l._blocks, region, REQUEST_BLOCK_BYTES, 1, nil)
	assert(fixed == .None)
	defer budget.block_pool_destroy(&l._blocks)
	l._records = make([dynamic]^H3_Record)
	defer delete(l._records)
	defer h3_handler_table_destroy(&l._handlers, context.allocator)
	requests: [3]http3.Server_Request
	response: http3.Server_Response

	for &r, i in requests {
		r.connection = u64(1 + i)
		r.method, r.target, r.authority, r.scheme = "GET", "/x", "synthetic.invalid", "https"
	}

	testing.expect_value(t, h3_on_request(&l, &requests[0], &response), http3.Response_Status.Pending)
	testing.expect(t, requests[0].user_data != nil, "the first request has its record")
	testing.expect_value(t, h3_on_request(&l, &requests[1], &response), http3.Response_Status.Ready)
	testing.expect_value(t, response.status, .Service_Unavailable)
	testing.expect(t, requests[1].user_data == nil, "the refused request has no record")
	testing.expect_value(t, len(l._records), 1)
	testing.expect_value(t, l._blocks.stats.exhausted, 1)

	h3_record_free(&l, l._records[0])
	response = {}
	testing.expect_value(t, h3_on_request(&l, &requests[2], &response), http3.Response_Status.Pending)
	testing.expect(t, requests[2].user_data != nil, "the block went to the next request")
	h3_record_free(&l, l._records[0])
	testing.expect_value(t, budget.block_pool_out(&l._blocks), 0)
}

@(test)
h3_record_blocks_go_back_wiped :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	testing.expect(t, h3_handler_table_init(&l._handlers, 8, l._config.allocator) == nil)
	l._handler = proc(_: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
		return .Waiting
	}
	region, failed := mem.alloc_bytes(REQUEST_BLOCK_BYTES, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	defer mem.free_bytes(region)
	defer sanitizer.address_unpoison(region)
	fixed := budget.block_pool_init_fixed(&l._blocks, region, REQUEST_BLOCK_BYTES, 1, nil)
	assert(fixed == .None)
	defer budget.block_pool_destroy(&l._blocks)
	l._records = make([dynamic]^H3_Record)
	defer delete(l._records)
	defer h3_handler_table_destroy(&l._handlers, context.allocator)
	r := http3.Server_Request {
		connection = 1,
		method     = "GET",
		target     = "/private",
		authority  = "synthetic.invalid",
		scheme     = "https",
		headers    = {{"authorization", "Bearer synthetic-secret", false}, {"cookie", "a=1", false}, {"cookie", "b=2", false}},
	}
	response: http3.Server_Response
	testing.expect_value(t, h3_on_request(&l, &r, &response), http3.Response_Status.Pending)
	rec := cast(^H3_Record)r.user_data
	if !testing.expect(t, rec != nil, "a record") do return
	testing.expect_value(t, h3_record_fields(rec, {{"Set-Cookie", "c=3"}}, 3, .OK, "GET", true), nil)
	h3_record_free(&l, rec)
	testing.expect_value(t, budget.block_pool_out(&l._blocks), 0)
	sanitizer.address_unpoison(region)
	testing.expect(t, mem.check_zero(region[budget.ARENA_BLOCK_HEADER:]), "the block went back holding the record's copies")
}

@(test)
h3_record_request_bytes_bound_the_server_config :: proc(t: ^testing.T) {
	least := h3_record_request_bytes({})
	testing.expect_value(t, least % REQUEST_BLOCK_BYTES, 0)
	testing.expect(t, least <= SERVER_DEFAULT_REQUEST_BYTES, "the defaults fit the default")
	testing.expect(t, least >= 2 * 16 * 1024 + 2 * 128 + budget.ARENA_BLOCK_HEADER, "the copies fit")
	wide := h3_record_request_bytes({max_request_field_bytes = 48 * 1024})
	testing.expect(t, wide > SERVER_DEFAULT_REQUEST_BYTES, "48 KiB sections need more than 64 KiB")

	r: Runtime
	h3 := Server_Config {
		protocols     = {.HTTP3},
		request_bytes = least,
		tls           = Accept_TLS_Config{get_certificate = h3_test_no_certificate},
	}
	_, valid := server_config_resolve(&r, h3)
	testing.expect(t, valid, "the least is enough")
	h3.request_bytes = least - REQUEST_BLOCK_BYTES
	_, valid = server_config_resolve(&r, h3)
	testing.expect(t, !valid, "less is refused")
	h3.http3.max_request_field_bytes = 48 * 1024
	h3.request_bytes = 0
	_, valid = server_config_resolve(&r, h3)
	testing.expect(t, !valid, "the default request_bytes is refused for 48 KiB sections")
	h3.request_bytes = wide
	_, valid = server_config_resolve(&r, h3)
	testing.expect(t, valid, "and enough is taken")
	h1 := Server_Config { protocols = {.HTTP1}, request_bytes = REQUEST_BLOCK_BYTES }
	_, valid = server_config_resolve(&r, h1)
	testing.expect(t, valid, "HTTP/1.1 alone is not bound by it")
}

@(test)
h3_credit_settings_left_unset_take_the_default_resident_part :: proc(t: ^testing.T) {
	r: Runtime
	config := Server_Config {
		protocols = {.HTTP3},
		tls       = Accept_TLS_Config{get_certificate = h3_test_no_certificate},
	}
	settings, valid := server_config_resolve(&r, config)
	testing.expect(t, valid)
	testing.expect_value(t, settings.http3.resident_window_bytes, 15 * 1024)
	testing.expect_value(t, settings.http3.resident_request_streams, 9)
	testing.expect_value(t, settings.http3.resident_uni_streams, 4)
	testing.expect_value(t, settings.http3.max_window_bytes, 1024 * 1024)
	testing.expect_value(t, settings.http3.send_floor_blocks, 0)
	testing.expect_value(t, h3_resident(settings.http3), quic.Stream_Resident{blocks = 41, ring_groups = 4})

	config.http3.max_request_streams = 4
	settings, valid = server_config_resolve(&r, config)
	testing.expect(t, valid)
	testing.expect_value(t, settings.http3.resident_request_streams, 4)

	config.http3 = {resident_window_bytes = 4 * 1024, resident_request_streams = 1, resident_uni_streams = 4}
	settings, valid = server_config_resolve(&r, config)
	testing.expect(t, valid)
	testing.expect_value(t, settings.http3.resident_window_bytes, 4 * 1024)
	testing.expect_value(t, settings.http3.max_window_bytes, 0)

	config.http3 = {send_floor_blocks = 2}
	settings, valid = server_config_resolve(&r, config)
	testing.expect(t, valid)
	testing.expect_value(t, settings.http3.resident_window_bytes, 15 * 1024)
	testing.expect_value(t, settings.http3.send_floor_blocks, 2)

	config.protocols = {.HTTP1}
	config.http3 = {}
	settings, valid = server_config_resolve(&r, config)
	testing.expect(t, valid)
	testing.expect_value(t, h3_credit_unset(H3_Server_Config{}), true)
	testing.expect_value(t, h3_credit_unset(H3_Server_Config{max_window_bytes = 1}), false)
}

@(test)
h3_credit_settings_are_checked_when_the_server_begins :: proc(t: ^testing.T) {
	Credit_Case :: struct {
		http3: H3_Server_Config,
		valid: bool,
		why:   string,
	}
	K :: 1024
	r: Runtime

	for entry in ([]Credit_Case {
		{{}, true, "nothing set"},
		{{resident_window_bytes = 4 * K, resident_request_streams = 1, resident_uni_streams = 4}, true, "S"},
		{{resident_window_bytes = 15 * K, resident_request_streams = 9, resident_uni_streams = 4}, true, "M"},
		{{resident_window_bytes = 256 * K, resident_request_streams = 100, resident_uni_streams = 16}, true, "L"},
		{
			{resident_window_bytes = 15 * K, resident_request_streams = 9, resident_uni_streams = 4, max_window_bytes = 4096 * K},
			true,
			"M lent up to 4 MiB",
		},
		{
			{resident_window_bytes = 15 * K, resident_request_streams = 9, resident_uni_streams = 4, max_window_bytes = 15 * K},
			true,
			"a largest window that is the resident one",
		},
		{{send_floor_blocks = 1}, true, "a send floor alone"},
		{
			{resident_window_bytes = 15 * K, resident_request_streams = 9, resident_uni_streams = 4, send_floor_blocks = 4},
			true,
			"M with a send floor",
		},
		{
			{resident_window_bytes = 15 * K, resident_request_streams = 128, resident_uni_streams = 4, max_request_streams = 128},
			true,
			"as many resident request streams as max_request_streams",
		},
		{{resident_window_bytes = 15 * K}, false, "a resident window without streams"},
		{{resident_request_streams = 9, resident_uni_streams = 4}, false, "resident streams without a window"},
		{{max_window_bytes = 1024 * K}, false, "a largest window without a resident one"},
		{
			{resident_window_bytes = 15 * K, resident_request_streams = 9, resident_uni_streams = 4, max_window_bytes = 14 * K},
			false,
			"a largest window under the resident one",
		},
		{
			{resident_window_bytes = 15 * K, resident_request_streams = 101, resident_uni_streams = 4},
			false,
			"more resident request streams than max_request_streams",
		},
		{
			{resident_window_bytes = 15 * K, resident_request_streams = 9, resident_uni_streams = 4, max_request_streams = 8},
			false,
			"a max_request_streams under the resident number",
		},
		{{resident_window_bytes = 1023, resident_request_streams = 9, resident_uni_streams = 4}, false, "a window under one block"},
		{{resident_window_bytes = 15 * K, resident_request_streams = 9, resident_uni_streams = 2}, false, "too few unidirectional streams"},
		{{resident_window_bytes = 15 * K, resident_request_streams = 9, resident_uni_streams = 17}, false, "too many unidirectional streams"},
		{{resident_window_bytes = -1, resident_request_streams = 9, resident_uni_streams = 4}, false, "a negative window"},
		{{send_floor_blocks = -1}, false, "a negative send floor"},
		{{send_floor_blocks = http3.MAX_SEND_FLOOR_BLOCKS + 1}, false, "a send floor past what a connection can send from"},
	}) {
		config := Server_Config {
			protocols = {.HTTP3},
			tls       = Accept_TLS_Config{get_certificate = h3_test_no_certificate},
			http3     = entry.http3,
		}
		_, valid := server_config_resolve(&r, config)
		testing.expectf(t, valid == entry.valid, "%s: valid %v", entry.why, valid)
		testing.expectf(t, h3_credit_valid(entry.http3) == entry.valid, "%s: the settings alone", entry.why)
		config.protocols = {.HTTP1}
		_, valid = server_config_resolve(&r, config)
		testing.expectf(t, valid, "%s: not looked at without HTTP/3", entry.why)
	}

	set := H3_Server_Config {
		resident_window_bytes    = 15 * K,
		resident_request_streams = 9,
		resident_uni_streams     = 4,
		max_window_bytes         = 240 * K,
		send_floor_blocks        = 4,
	}
	live, _ := h3_listen_config_resolve(set)
	testing.expect_value(t, live.resident_window_bytes, 15 * K)
	testing.expect_value(t, live.resident_request_streams, 9)
	testing.expect_value(t, live.resident_uni_streams, 4)
	testing.expect_value(t, live.max_window_bytes, 240 * K)
	testing.expect_value(t, live.send_floor_blocks, 4)
	testing.expect(t, !h3_resident_housed(set, live), "a resident part needs the pools of a server")
	testing.expect(t, !h3_resident_housed({send_floor_blocks = 1}, {send_floor_blocks = 1}), "so does a send floor")
	testing.expect(t, h3_resident_housed({}, {}), "nothing resident needs no pool")
}

h3_test_no_certificate :: proc(hello: ^Client_Hello_Info, user: rawptr) -> ^Certificate {
	return nil
}

h3_test_record_blocks :: proc(l: ^H3_Server) {
	initialized := budget.block_pool_init(
		&l._blocks,
		{ block_bytes = REQUEST_BLOCK_BYTES, keep = H3_RECORD_SPARES, backing = context.allocator },
	)
	assert(initialized == .None)
}

refusing_allocator :: proc() -> mem.Allocator {
	return {
		procedure = proc(
			_: rawptr,
			mode: mem.Allocator_Mode,
			_, _: int,
			_: rawptr,
			_: int,
			_ := #caller_location,
		) -> ([]byte, mem.Allocator_Error) {
			return nil, .Out_Of_Memory if mode != .Free && mode != .Free_All else .None
		},
	}
}

@(test)
h3_handler_cap_fails_closed_when_the_count_cannot_be_kept :: proc(t: ^testing.T) {
	l: H3_Server
	l._config.allocator = refusing_allocator()
	rec := H3_Record { connection = 7 }
	testing.expect(t, !h3_handler_started(&l, &rec), "a handler started that the cap did not count")
	testing.expect(t, !rec.counted)
	testing.expect_value(t, h3_connection_handlers(&l, 7), 0)
}

@(test)
h3_handlers_are_bounded_across_closed_connections :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	l._config.max_connections = 2
	l._config.max_request_streams = 3
	l._live.config.max_connections = h3_listener_connections(l._config, 4)
	h3_test_record_blocks(&l)
	testing.expect(t, h3_handler_table_init(&l._handlers, 8, l._config.allocator) == nil)
	defer budget.block_pool_destroy(&l._blocks)
	testing.expect_value(t, h3_handlers_max(&l), 6)
	l._handler = proc(_: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
		return .Waiting
	}
	l._records = make([dynamic]^H3_Record)
	defer {
		for len(l._records) > 0 {
			h3_record_free(&l, l._records[0])
		}
		testing.expect_value(t, l._started, 0)
		delete(l._records)
		h3_handler_table_destroy(&l._handlers, context.allocator)
	}
	requests: [7]http3.Server_Request
	response: http3.Server_Response

	for &r, i in requests[:6] {
		r.connection = u64(1 + i / 3)
		r.method, r.target, r.authority, r.scheme = "GET", "/x", "synthetic.invalid", "https"
		testing.expect_value(t, h3_on_request(&l, &r, &response), http3.Response_Status.Pending)
		h3_on_release(&l, &r)
	}

	testing.expect_value(t, len(l._records), 6)
	third := &requests[6]
	third.connection = 3
	third.method, third.target, third.authority, third.scheme = "GET", "/x", "synthetic.invalid", "https"
	response = {}
	testing.expect_value(t, h3_on_request(&l, third, &response), http3.Response_Status.Ready)
	testing.expect_value(t, response.status, .Service_Unavailable)
	testing.expect(t, third.user_data == nil, "the refused request has a record")
	testing.expect_value(t, len(l._records), 6)

	l._handler = proc(_: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
		return .Done if request.closed else .Waiting
	}
	l._records[0].dirty = true
	testing.expect(t, h3_run_changed(&l))
	testing.expect_value(t, h3_on_request(&l, third, &response), http3.Response_Status.Pending)
	testing.expect(t, third.user_data != nil, "the request started once a handler finished")
}

H3_Lookup_Probe :: struct {
	other:   H3_Stream_Id,
	stale:   H3_Stream_Id,
	own:     ^H3_Record,
	found:   ^H3_Record,
	missing: Error,
	running: ^H3_Record,
}

h3_lookup_handler :: proc(l: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result {
	p := cast(^H3_Lookup_Probe)user
	if p.other == {} {
		return .Waiting
	}
	p.running = l._handling
	p.own, _ = h3_record_get(l, request.id)
	p.found, _ = h3_record_get(l, p.other)
	_, p.missing = h3_record_get(l, p.stale)
	return .Waiting
}

@(test)
h3_record_get_finds_the_running_record :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		probe := new(H3_Lookup_Probe)
		defer free(probe)
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, probe, h3_lookup_handler)
		defer h3_bare_listener_free(l)

		open :: proc(l: ^H3_Server, r: ^http3.Server_Request) -> ^H3_Record {
			response: http3.Server_Response
			_ = h3_on_request(l, r, &response)
			return cast(^H3_Record)r.user_data
		}
		base := http3.Server_Request {
			method    = "GET",
			target    = "/x",
			authority = "synthetic.invalid",
			scheme    = "https",
		}
		r1, r2, r3 := base, base, base
		a, b, gone := open(l, &r1), open(l, &r2), open(l, &r3)
		if !testing.expect(t, a != nil && b != nil && gone != nil, "three records") {
			return
		}
		probe.stale = gone.request.id
		h3_record_free(l, gone)
		testing.expect(t, l._handling == nil, "no handler runs")

		probe.other = b.request.id
		a.dirty = true
		testing.expect(t, h3_run_changed(l), "a's handler ran")
		testing.expect(t, probe.running == a, "a was the running record")
		testing.expect(t, probe.own == a, "a found itself")
		testing.expect(t, probe.found == b, "b found by the scan")
		testing.expect(t, probe.missing != nil, "a freed record is not found")
		testing.expect(t, l._handling == nil, "nothing runs after the handler")

		l._handling = a
		h3_record_free(l, a)
		testing.expect(t, l._handling == nil, "a freed record is not the running one")
	})
}

H3_Nest_Probe :: struct {
	outer, inner, other: ^H3_Record,
	free_other:          bool,
	after:               ^H3_Record,
	inner_saw:           ^H3_Record,
}

h3_nest_handler :: proc(l: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result {
	p := cast(^H3_Nest_Probe)user
	if p.outer == nil {
		return .Waiting
	}
	if &p.inner.request == request {
		p.inner_saw = l._handling
		if p.free_other {
			h3_record_free(l, p.other)
		}
		return .Waiting
	}
	if &p.outer.request != request {
		return .Waiting
	}
	h3_record_run(l, p.inner)
	p.after = l._handling
	return .Waiting
}

@(test)
h3_nested_record_run_restores_the_running_record :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		for free_other in ([]bool{false, true}) {
			probe := new(H3_Nest_Probe)
			defer free(probe)
			l := new(H3_Server)
			defer free(l)
			h3_bare_listener(l, p, probe, h3_nest_handler)
			defer h3_bare_listener_free(l)

			base := http3.Server_Request {
				method    = "GET",
				target    = "/x",
				authority = "synthetic.invalid",
				scheme    = "https",
			}
			r1, r2, r3 := base, base, base
			response: http3.Server_Response
			_ = h3_on_request(l, &r1, &response)
			_ = h3_on_request(l, &r2, &response)
			_ = h3_on_request(l, &r3, &response)
			probe.outer = cast(^H3_Record)r1.user_data
			probe.inner = cast(^H3_Record)r2.user_data
			probe.other = cast(^H3_Record)r3.user_data
			probe.free_other = free_other
			h3_record_run(l, probe.outer)
			testing.expect(t, probe.inner_saw == probe.inner, "the inner run named its record")
			if free_other {
				testing.expect(t, probe.after == nil, "an outer record restored after a free")
			} else {
				testing.expect(t, probe.after == probe.outer, "the outer record was not restored")
			}
			testing.expect(t, l._handling == nil, "a record still named as running")
		}
	})
}

@(test)
h3_record_borrows_the_request_head :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		probe := new(H3_Lookup_Probe)
		defer free(probe)
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, probe, h3_lookup_handler)
		defer h3_bare_listener_free(l)

		fields := []http3.Field {
			{ name = "user-agent", value = "synthetic/1" },
			{ name = "cookie", value = "a=1" },
			{ name = "accept", value = "*/*" },
			{ name = "cookie", value = "b=2" },
		}
		r := http3.Server_Request {
			method    = "GET",
			target    = "/x",
			authority = "synthetic.invalid",
			scheme    = "https",
			headers   = fields,
		}
		response: http3.Server_Response
		_ = h3_on_request(l, &r, &response)
		rec := cast(^H3_Record)r.user_data
		if !testing.expect(t, rec != nil, "the request has a record") {
			return
		}

		testing.expect(t, r.hold == &rec.held, "the record holds the request's block")
		testing.expect(t, raw_data(rec.request.method) == raw_data(r.method), "the method copied")
		testing.expect(t, raw_data(rec.request.path) == raw_data(r.target), "the path copied")
		testing.expect(t, raw_data(rec.request.authority) == raw_data(r.authority), "the authority copied")
		if testing.expect_value(t, len(rec.request.headers), 3) {
			agent := rec.request.headers[0]
			testing.expect(t, raw_data(agent.value) == raw_data(fields[0].value), "a value copied")
			testing.expect(t, raw_data(agent.name) == raw_data(fields[0].name), "a name copied")
			testing.expect_value(t, rec.request.headers[1].value, "a=1; b=2")
			testing.expect(t, raw_data(rec.request.headers[2].value) == raw_data(fields[2].value))
		}

		for len(l._records) > 0 {
			h3_record_free(l, l._records[0])
		}
		testing.expect(t, r.hold == nil, "the hold outlived the record")
	})
}

H3_Bytes_Probe :: struct {
	body:   []u8,
	error:  Error,
	before: int,
	during: int,
}

h3_bytes_handler :: proc(l: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result {
	p := cast(^H3_Bytes_Probe)user
	tracking := cast(^mem.Tracking_Allocator)l._config.allocator.data
	p.before = int(tracking.total_allocation_count)
	headers := []http.Header{{ name = "X-Answer", value = "whole" }}
	p.error = h3_respond_bytes(l, request.id, .OK, p.body, headers)
	p.during = int(tracking.total_allocation_count) - p.before
	return .Done
}

@(test)
h3_respond_bytes_holds_the_answer_in_the_record :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		probe := new(H3_Bytes_Probe)
		defer free(probe)
		long := make([]u8, 3 * H3_BODY_PIECE + 7)
		defer delete(long)
		probe.body = long
		for &b, i in probe.body {
			b = u8('a' + i % 26)
		}
		tracking: mem.Tracking_Allocator
		mem.tracking_allocator_init(&tracking, context.allocator, context.allocator)
		defer mem.tracking_allocator_destroy(&tracking)
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, probe, h3_bytes_handler)
		l._config.allocator = mem.tracking_allocator(&tracking)
		defer h3_bare_listener_free(l)

		r := http3.Server_Request {
			method    = "GET",
			target    = "/x",
			authority = "synthetic.invalid",
			scheme    = "https",
		}
		response: http3.Server_Response
		status := h3_on_request(l, &r, &response)
		testing.expect_value(t, probe.error, nil)
		testing.expect_value(t, probe.during, 0)
		testing.expect_value(t, status, http3.Response_Status.Ready)
		testing.expect_value(t, response.status, .OK)
		rec := cast(^H3_Record)r.user_data
		if !testing.expect(t, rec != nil && rec.whole && !rec.abandoned, "the answer is the record's") {
			return
		}
		testing.expect(t, rec.exchange == nil, "an exchange was made")
		names: [dynamic]string
		defer delete(names)
		for field in response.headers {
			append(&names, field.name)
		}
		testing.expect_value(t, len(names), 2)
		testing.expect(t, len(names) == 2 && names[0] == "x-answer" && names[1] == "content-length")

		got: [dynamic]u8
		defer delete(got)
		chunk: [1024]u8
		for _ in 0 ..< 16 {
			n, step := response.stream.next(response.stream.data, chunk[:])
			append(&got, ..chunk[:n])
			if step == .Done do break
			testing.expect_value(t, step, http3.Stream_Status.Chunk)
		}
		testing.expect(t, string(got[:]) == string(probe.body), "the body as given")

		short := "Hello, World!"
		probe.body = transmute([]u8)short
		r2 := http3.Server_Request {
			method    = "GET",
			target    = "/y",
			authority = "synthetic.invalid",
			scheme    = "https",
		}
		response = {}
		status = h3_on_request(l, &r2, &response)
		testing.expect_value(t, probe.during, 0)
		testing.expect_value(t, status, http3.Response_Status.Ready)
		testing.expect(t, response.stream.next == nil, "a stream for one frame")
		testing.expect(t, string(response.body) == short, "the body as given")
		testing.expect(t, raw_data(response.body) != raw_data(short), "the body not copied")
	})
}

@(test)
h3_record_marks_its_connection_through_the_request :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		probe := new(H3_Lookup_Probe)
		defer free(probe)
		l := new(H3_Server)
		defer free(l)
		h3_bare_listener(l, p, probe, h3_lookup_handler)
		defer h3_bare_listener_free(l)

		live := new(http3.Live)
		defer free(live)
		live.serial = 7
		r := http3.Server_Request {
			method     = "GET",
			target     = "/x",
			authority  = "synthetic.invalid",
			scheme     = "https",
			connection = 7,
			live       = live,
		}
		response: http3.Server_Response
		_ = h3_on_request(l, &r, &response)
		rec := cast(^H3_Record)r.user_data
		if !testing.expect(t, rec != nil, "the request has a record") {
			return
		}
		live.marked = false
		h3_record_mark(rec)
		testing.expect(t, live.marked, "the connection was not marked through its request")

		h3_record_closed(rec, false)
		live.marked = false
		h3_record_mark(rec)
		testing.expect(t, !live.marked, "a released request reached its connection")
	})
}

@(test)
h3_handler_table_counts_as_a_map_counts :: proc(t: ^testing.T) {
	table: H3_Handler_Table
	defer h3_handler_table_destroy(&table, context.allocator)
	testing.expect(t, h3_handler_table_init(&table, 400, context.allocator) == nil)
	testing.expect_value(t, len(table.entries), 1024)
	model := make(map[u64]int)
	defer delete(model)
	state := u64(0x2545f4914f6cdd1d)

	for step in 0 ..< 20_000 {
		state ~= state << 13
		state ~= state >> 7
		state ~= state << 17
		connection := state % 300 + 1
		if step % 7 == 0 {
			connection = u64(step % 5) << 32 + 1
		}

		at := h3_handler_find(&table, connection)
		testing.expect_value(t, at >= 0, connection in model)
		if state & 1 == 0 {
			if at < 0 {
				inserted, ok := h3_handler_insert(&table, connection)
				testing.expect(t, ok)
				at = inserted
			}

			table.entries[at].count += 1
			model[connection] += 1
		} else if at >= 0 {
			table.entries[at].count -= 1
			model[connection] -= 1
			if table.entries[at].count == 0 {
				h3_handler_remove(&table, at)
				delete_key(&model, connection)
			}
		}

		testing.expect_value(t, table.used, len(model))
	}

	for connection, count in model {
		at := h3_handler_find(&table, connection)
		testing.expect(t, at >= 0 && table.entries[at].count == count)
	}

	testing.expect(t, 2 * table.used <= len(table.entries))
}

@(test)
h3_run_changed_frees_finished_records_in_one_pass_keeping_order :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	h3_test_record_blocks(&l)
	testing.expect(t, h3_handler_table_init(&l._handlers, 8, l._config.allocator) == nil)
	defer budget.block_pool_destroy(&l._blocks)
	l._handler = proc(_: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
		return .Done if request.closed else .Waiting
	}
	l._records = make([dynamic]^H3_Record)
	defer {
		for len(l._records) > 0 {
			h3_record_free(&l, l._records[0])
		}
		delete(l._records)
		h3_handler_table_destroy(&l._handlers, context.allocator)
	}
	COUNT :: 7
	requests: [COUNT]http3.Server_Request
	response: http3.Server_Response
	for &r, i in requests {
		r.connection = u64(i % 2 + 1)
		testing.expect_value(t, h3_on_request(&l, &r, &response), http3.Response_Status.Pending)
	}
	testing.expect_value(t, len(l._records), COUNT)
	testing.expect_value(t, l._started, COUNT)
	opened: [COUNT]^H3_Record
	copy(opened[:], l._records[:])
	for i in ([?]int{0, 2, 3, 6}) {
		h3_on_release(&l, &requests[i])
	}
	frees := l._frees

	testing.expect(t, h3_run_changed(&l))
	testing.expect_value(t, l._frees - frees, 4)
	testing.expect_value(t, len(l._records), 3)
	for kept, i in ([?]int{1, 4, 5}) {
		testing.expect(t, l._records[i] == opened[kept], "the open records keep their order")
	}
	testing.expect_value(t, l._started, 3)
	testing.expect_value(t, h3_connection_handlers(&l, 1), 1)
	testing.expect_value(t, h3_connection_handlers(&l, 2), 2)
	testing.expect(t, !h3_run_changed(&l))
	testing.expect_value(t, len(l._records), 3)
}

@(test)
h3_handler_table_holds_the_planned_connections_and_refuses_past_them :: proc(t: ^testing.T) {
	CONNECTIONS :: 100
	table: H3_Handler_Table
	defer h3_handler_table_destroy(&table, context.allocator)
	testing.expect(t, h3_handler_table_init(&table, CONNECTIONS, context.allocator) == nil)
	testing.expect_value(t, len(table.entries), 256)
	entries := raw_data(table.entries)

	for connection in u64(1) ..= u64(len(table.entries) / 2) {
		at, ok := h3_handler_insert(&table, connection)
		testing.expect(t, ok && table.entries[at].connection == connection)
	}

	testing.expect(t, table.used >= CONNECTIONS)
	at, refused := h3_handler_insert(&table, 1 << 40)
	testing.expect(t, !refused && at < 0, "a full table refuses, it does not grow")
	testing.expect(t, raw_data(table.entries) == entries && len(table.entries) == 256)
	h3_handler_remove(&table, h3_handler_find(&table, 7))
	at, refused = h3_handler_insert(&table, 1 << 40)
	testing.expect(t, refused && h3_handler_find(&table, 1 << 40) == at)

	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	l._config.max_connections = 1
	h3_test_record_blocks(&l)
	defer budget.block_pool_destroy(&l._blocks)
	testing.expect(t, h3_handler_table_init(&l._handlers, 1, l._config.allocator) == nil)
	defer h3_handler_table_destroy(&l._handlers, context.allocator)
	l._handler = proc(_: ^H3_Server, _: ^H3_Request, _: rawptr) -> Resume_Result {
		return .Waiting
	}
	l._records = make([dynamic]^H3_Record)
	defer {
		for len(l._records) > 0 {
			h3_record_free(&l, l._records[0])
		}
		delete(l._records)
	}
	requests: [H3_HANDLER_TABLE_MIN / 2 + 1]http3.Server_Request
	response: http3.Server_Response
	for &r, i in requests[:len(requests) - 1] {
		r.connection = u64(i + 1)
		testing.expect_value(t, h3_on_request(&l, &r, &response), http3.Response_Status.Pending)
	}
	last := &requests[len(requests) - 1]
	last.connection = u64(len(requests))
	response = {}
	testing.expect_value(t, h3_on_request(&l, last, &response), http3.Response_Status.Ready)
	testing.expect_value(t, response.status, .Service_Unavailable)
	testing.expect(t, last.user_data == nil, "the refused request has no record")
}

@(test)
h3_planned_listener_holds_every_planned_connection :: proc(t: ^testing.T) {
	settings := H3_Server_Config {
		max_connections = 12_500,
	}
	testing.expect_value(t, h3_listener_connections(settings, 4), 12_500)
	pools: H3_Request_Pools
	storage: [1]budget.Block_Pool
	pools.connections.pools = storage[:]
	settings.request_pools = &pools
	testing.expect_value(t, h3_listener_connections(settings, 4), 50_000)
	testing.expect_value(t, h3_listener_connections(settings, 1), 12_500)
}

@(test)
h3_connection_pool_admits_every_planned_connection_across_shards :: proc(t: ^testing.T) {
	PLANNED :: 40
	WORKERS :: 4
	STRIDE :: 128
	region, error := mem.alloc_bytes(PLANNED * STRIDE, budget.BLOCK_ALIGNMENT)
	testing.expect_value(t, error, nil)
	defer {
		sanitizer.address_unpoison(region)
		mem.free_bytes(region)
	}
	gauge: Load_Gauge
	pools: H3_Request_Pools
	initialized := h3_request_pools_init(
		&pools,
		&gauge,
		WORKERS,
		nil,
		budget.BLOCK_ALIGNMENT,
		nil,
		nil,
		nil,
		budget.BLOCK_ALIGNMENT,
		region,
		STRIDE,
		nil,
		budget.BLOCK_ALIGNMENT,
		nil,
		budget.BLOCK_ALIGNMENT,
		nil,
		budget.BLOCK_ALIGNMENT,
		nil,
		budget.BLOCK_ALIGNMENT,
		nil,
		budget.BLOCK_ALIGNMENT,
		context.allocator,
	)
	testing.expect_value(t, initialized, nil)
	shards := pools.connections.pools
	taken: [PLANNED][^]u8
	owner: [PLANNED]int
	shares := [WORKERS]int{ 4, 12, 12, 12 }
	n := 0

	for share, shard in shares {
		for _ in 0 ..< share {
			block, failed := budget.block_take(&shards[shard])
			testing.expectf(t, failed == nil, "connection %d on shard %d", n, shard)
			taken[n], owner[n] = block, shard
			n += 1
		}
	}

	for k in 0 ..< shares[0] {
		budget.block_give(&shards[0], taken[k])
		block, failed := budget.block_take(&shards[1])
		testing.expectf(t, failed == nil, "shard 1 takes a block shard 0 gave back (%d)", k)
		taken[k], owner[k] = block, 1
	}

	for &shard in shards {
		_, failed := budget.block_take(&shard)
		testing.expect_value(t, failed, budget.Allocator_Error.Exhausted)
	}

	testing.expect_value(t, budget.sharded_pool_view(&pools.connections, "").used, PLANNED)

	for block, k in taken {
		budget.block_give(&shards[owner[k]], block)
	}

	testing.expect_value(t, pools.connections.overflow.spares, PLANNED)
	h3_request_pools_destroy(&pools)
}

H3_STORE_WORKERS :: 4
H3_STORE_BLOCKS :: 2000
H3_STORE_PART :: H3_STORE_BLOCKS / (H3_STORE_WORKERS + 1)

H3_Store :: struct {
	region:    []u8,
	gauge:     Load_Gauge,
	pools:     H3_Request_Pools,
	listeners: []H3_Server,
}

h3_store_open :: proc(t: ^testing.T, s: ^H3_Store) -> bool {
	region, error := mem.alloc_bytes(H3_STORE_BLOCKS * quic.STREAM_STORE_STRIDE, budget.BLOCK_ALIGNMENT)
	assert(error == nil)
	s.region = region
	s.listeners = make([]H3_Server, H3_STORE_WORKERS)
	none :: budget.BLOCK_ALIGNMENT
	initialized := h3_request_pools_init(
		&s.pools,
		&s.gauge,
		H3_STORE_WORKERS,
		nil,
		none,
		nil,
		region,
		nil,
		none,
		nil,
		none,
		nil,
		none,
		nil,
		none,
		nil,
		none,
		nil,
		none,
		nil,
		none,
		context.allocator,
	)

	for &l, index in s.listeners {
		l._live.config.stream_store.pool = &s.pools.streams.pools[index]
	}

	return testing.expect_value(t, initialized, nil)
}

h3_store_close :: proc(s: ^H3_Store) {
	h3_request_pools_destroy(&s.pools)
	delete(s.listeners)
	sanitizer.address_unpoison(s.region)
	mem.free_bytes(s.region)
}

@(test)
h3_a_loaded_listener_reaches_the_stream_blocks_the_others_leave_unused :: proc(t: ^testing.T) {
	HELD :: 100
	s: H3_Store
	defer h3_store_close(&s)
	if !h3_store_open(t, &s) { return }
	testing.expect_value(t, s.pools.streams.pools[0].keep, H3_STORE_PART)
	held: [H3_STORE_BLOCKS / HELD][HELD][^]u8
	idle := (H3_STORE_WORKERS - 1) * budget.BLOCK_STEAL_BATCH

	for &loaded, turn in s.listeners {
		for &l, index in s.listeners {
			if index != turn { h3_idle_blocks_return(&l) }
		}

		store := loaded._live.config.stream_store.pool
		served := 0

		for &blocks in held {
			if budget.block_take_all(store, blocks[:]) != nil { break }
			served += 1
		}

		testing.expectf(
			t,
			served == (H3_STORE_BLOCKS - idle) / HELD,
			"listener %d held %d connections of %d blocks out of %d",
			turn,
			served,
			HELD,
			H3_STORE_BLOCKS,
		)

		for &blocks in held[:served] {
			budget.block_give_all(store, blocks[:])
		}
	}
}

@(test)
h3_a_listener_with_a_connection_hands_back_half_of_its_unused_blocks_when_due :: proc(t: ^testing.T) {
	s: H3_Store
	defer h3_store_close(&s)
	if !h3_store_open(t, &s) { return }
	l := &s.listeners[0]
	store := l._live.config.stream_store.pool
	l._live.ln.occupied = 1
	h3_idle_blocks_return(l)
	testing.expect_value(t, store.spares, H3_STORE_PART / 2)
	testing.expect_value(t, s.pools.streams.overflow.spares, H3_STORE_PART + H3_STORE_PART / 2)

	store.idle_due = max(i64)
	h3_idle_blocks_return(l)
	testing.expect_value(t, store.spares, H3_STORE_PART / 2)

	l._live.ln.occupied = 0
	h3_idle_blocks_return(l)
	testing.expect_value(t, store.spares, budget.BLOCK_STEAL_BATCH)
}

@(test)
h3_a_listener_without_a_planned_store_has_no_blocks_to_hand_back :: proc(t: ^testing.T) {
	l := new(H3_Server)
	defer free(l)
	h3_idle_blocks_return(l)
	testing.expect(t, l._live.config.stream_store.pool == nil)
}
