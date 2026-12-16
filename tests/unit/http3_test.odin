package async

import "base:runtime"
import "base:sanitizer"
import "budget"
import "core:mem"
import "core:net"
import "core:strings"
import "core:testing"
import "core:time"
import http "http"
import http3 "http/v3"
import "owned"
import "quic"

// Zero fields take the capsule's defaults; set fields pass through; what the
// capsule would refuse is refused before binding.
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
	// The named defaults are the capsule's, and the body's is 64 KiB.
	testing.expect_value(t, H3_DEFAULT_TIMEOUT, want.request_timeout)
	testing.expect_value(t, live.max_connections, H3_DEFAULT_CONNECTIONS)
	testing.expect_value(t, live.max_request_body, H3_DEFAULT_REQUEST_BODY_BYTES)
	testing.expect_value(t, H3_DEFAULT_REQUEST_BODY_BYTES, 64 * 1024)
	// Zero asks for the default receive buffer, which the capsule picks.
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
		},
	)
	testing.expect(t, valid)
	testing.expect_value(t, live.receive_buffer_bytes, 1 << 20)
	testing.expect_value(t, live.request_idle_timeout, 7 * time.Second)
	testing.expect(t, live.response_min_rate == 2048 && live.response_rate_grace == 3 * time.Second)
	testing.expect_value(t, H3_DEFAULT_RESPONSE_MIN_RATE, 500)
	testing.expect_value(t, H3_DEFAULT_RESPONSE_RATE_GRACE, 20 * time.Second)
	testing.expect(t, live.idle.timeout == 5 * time.Second && live.handshake_timeout == 2 * time.Second && live.request_timeout == 3 * time.Second)
	testing.expect(t, live.max_connections == 8 && live.max_connections_per_address == 2 && live.retry_above == 4)
	testing.expect(t, live.max_request_body == 1 << 20 && live.max_request_fields == 64 && live.max_request_field_bytes == 8192)
	testing.expect(t, live.qpack.table_capacity == 4096 && live.ecn && live.enable_connect_protocol)
	testing.expect(t, live.no_continue, "no_continue reaches the capsule")
	live, valid = h3_listen_config_resolve({endpoint = endpoint, certificates = certs, receive_buffer_bytes = H3_RECEIVE_BUFFER_OFF})
	testing.expect(t, valid, "the receive buffer left to the system")
	testing.expect_value(t, http3.listener_receive_buffer(live), 0)
	// 100 request streams at once by default (RFC 9114 section 6.1), any
	// number up to H3_MAX_REQUEST_STREAMS when set.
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
			{endpoint = endpoint, certificates = certs, max_connection_duration = -time.Second},
			{endpoint = endpoint, certificates = certs, max_request_streams = -1},
			{endpoint = endpoint, certificates = certs, max_request_streams = H3_MAX_REQUEST_STREAMS + 1},
		}) {
		_, refused := h3_listen_config_resolve(bad)
		testing.expectf(t, !refused, "refused: %v", bad)
	}
}

// Response fields: names lowercased, forbidden fields and content-length
// dropped, content-length written from the head where a body is allowed, and
// an invalid name or value refused.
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
	count, ok := h3_response_fields(fields[:], names[:], headers, 12, 200, "GET", true)
	testing.expect(t, ok)
	testing.expect_value(t, count, 3)
	testing.expect(t, fields[0].name == "content-type" && fields[0].value == "text/plain")
	testing.expect(t, fields[1].name == "x-trace" && fields[1].value == "a b")
	testing.expect(t, fields[2].name == "content-length" && fields[2].value == "12")
	// Values are copied beside their names: no field borrows from headers.
	for field in fields[:count] {
		at := uintptr(raw_data(field.value))
		testing.expect(t, at >= uintptr(&names[0]) && at < uintptr(&names[0]) + uintptr(len(names)),"the value lies in names")
	}

	count, ok = h3_response_fields(fields[:], names[:], headers[:1], 12, 204, "GET", true)
	testing.expect(t, ok && count == 1, "no content-length on a 204")
	count, ok = h3_response_fields(fields[:], names[:], headers[:1], 12, 200, "HEAD", true)
	testing.expect(t, ok && count == 2, "HEAD keeps the length of the body it does not carry")
	count, ok = h3_response_fields(fields[:], names[:], headers[:1], -1, 200, "GET", true)
	testing.expect(t, ok && count == 1, "no length without one")
	count, ok = h3_response_fields(fields[:], names[:], headers[:1], 12, 200, "", false)
	testing.expect(t, ok && count == 1, "a tunnel head takes no length")

	for bad in ([]http.Header{{"bad name", "x"}, {"x-ok", "line\r\nbreak"}, {"", "x"}, {"x-nul", "a\x00b"}}) {
		_, refused := h3_response_fields(fields[:], names[:], []http.Header{bad}, -1, 200, "GET", true)
		testing.expectf(t, !refused, "refused %q: %q", bad.name, bad.value)
	}
	many: [9]http.Header
	for &header in many {
		header = {"x-many", "1"}
	}
	_, ok = h3_response_fields(fields[:], names[:], many[:], -1, 200, "GET", true)
	testing.expect(t, !ok, "more fields than fit")
	_, ok = h3_response_fields(fields[:], names[:20], headers[:1], -1, 200, "GET", true)
	testing.expect(t, !ok, "a value past the room in names")
}

// A padded field value is malformed over HTTP/3 (RFC 9114 section 4.2), and
// the SP and HTAB at either end are not part of it (RFC 9110 section 5.5): the
// response and tunnel fields carry each value without them. Other control
// bytes stay refused.
@(test)
h3_response_fields_trim_padded_values :: proc(t: ^testing.T) {
	fields: [8]http3.Field
	names: [128]u8
	headers := []http.Header{{"X-A", " a"}, {"X-B", "b\t"}, {"X-C", " \tc d\t "}, {"X-E", " "}}
	count, ok := h3_response_fields(fields[:], names[:], headers, 3, 200, "GET", true)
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
		_, refused := h3_response_fields(fields[:], names[:], []http.Header{{"x-a", bad}}, -1, 200, "GET", true)
		testing.expectf(t, !refused, "refused %q", bad)
	}
}

// The record copies the fields it keeps, and holds at most
// http.MAX_HEADER_SIZE octets of names and values: a longer head is .Capacity
// and leaves the record as it was.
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
	testing.expect_value(t, h3_record_fields(rec, fits, -1, 200, "", false), nil)
	testing.expect(t, len(rec.fields) == 1 && rec.fields[0].value == short)
	testing.expect(t, raw_data(rec.fields[0].value) != raw_data(short), "the value is copied")
	kept := rec.fields
	long := strings.repeat("a", http.MAX_HEADER_SIZE - 1)
	defer delete(long)
	over := []http.Header{{"xy", long}}
	testing.expect_value(t, h3_record_fields(rec, over, -1, 200, "", false), .Capacity)
	testing.expect(t, raw_data(rec.fields) == raw_data(kept) && len(rec.fields) == 1, "the record is unchanged")
}

// A section whose QPACK block could pass http3.RESPONSE_BLOCK_BYTES is
// .Capacity and leaves the record as it was. One field "x" with a value of v
// octets bounds the block at v + 70: the section prefix 8, :status 16, date
// 39, the field 1 + v + 6.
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
	testing.expect_value(t, h3_record_fields(rec, {{"x", under}}, -1, 200, "", false), nil)
	kept := rec.fields
	over := strings.repeat("v", http3.RESPONSE_BLOCK_BYTES - 69)
	defer delete(over)
	testing.expect_value(t, h3_record_fields(rec, {{"x", over}}, -1, 200, "", false), .Capacity)
	testing.expect(t, raw_data(rec.fields) == raw_data(kept) && rec.fields[0].value == under, "the record is unchanged")
}

// The calls refuse a listener that never began, and begin refuses bad
// arguments without touching the listener.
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

// The rate a handler sets with h3_response_min_rate reaches the capsule's
// request when the answer is handed over.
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
	rec.status = 200
	rec.rate_override = -1
	x: Exchange_Body
	x.state = .Producing
	rec.exchange = &x
	r: http3.Server_Request
	r.user_data = rec
	response: http3.Server_Response
	testing.expect_value(t, h3_on_request(&l, &r, &response), http3.Response_Status.Ready)
	testing.expect_value(t, r.response_min_rate, -1)
	testing.expect_value(t, response.status, 200)
}

// Rapid Reset at the facade: a connection never has more than
// max_request_streams handlers started and not finished (100 by default,
// H3_DEFAULT_REQUEST_STREAMS). A request past that waits without a record,
// and starts once a handler of its connection returned .Done; other
// connections are not held back.
@(test)
h3_handlers_per_connection_stay_within_the_stream_limit :: proc(t: ^testing.T) {
	starts := 0
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	h3_test_record_blocks(&l)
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
		// A handler whose backend work outlives its request's reset.
		return .Waiting
	}
	l._records = make([dynamic]^H3_Record)
	defer {
		for len(l._records) > 0 {
			h3_record_free(&l, l._records[0])
		}
		testing.expect_value(t, len(l._handlers), 0)
		delete(l._records)
		delete(l._handlers)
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
	// Its stream was reset: the capsule releases it with no record to close.
	first := &requests[0]
	h3_on_release(&l, first)
	testing.expect_value(t, h3_on_request(&l, waiting, &response), http3.Response_Status.Pending)
	testing.expect(t, waiting.user_data == nil, "a reset request whose handler still runs keeps its place")
	// Its handler returns .Done: the waiting request starts.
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

// Stopping the listener gives every open record its closed handler call and
// frees it: none is skipped while the records are removed one by one.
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
	delete(l._handlers)
	budget.block_pool_destroy(&l._blocks)
	testing.expect_value(t, track.current_memory_allocated, 0)
}

H3_Early_Probe :: struct {
	calls, accepted: int,
	method, path:    rawptr,
	early:           bool,
}

// The early-data policy runs over a view on the stack: accepting or refusing,
// any number of times, it allocates nothing and opens no request record.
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

// A handler that answers with an exchange on its answer_at run and cancels or
// fails that exchange on its end_at run, as h3_respond's contract allows.
H3_End_Probe :: struct {
	x:         Exchange_Body,
	mode:      H3_End_Mode,
	answer_at: int,
	end_at:    int,
	runs:      int,
	respond:   Error,
	ended:     bool,
	// The exchange's head storage, captured before the end frees it.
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
		   exchange_respond(&c.x, {status = 200, headers = headers, content_length = 4}) == nil {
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

// A listener on p's task with no capsule: h3_on_request and h3_run_changed
// driven by hand.
h3_bare_listener :: proc(l: ^H3_Server, p: ^Wait_Probe, user: rawptr, handler: H3_Handler) {
	l._self = l
	l._task = &p.task
	l._config.allocator = context.allocator
	l._handler = handler
	l._user = user
	l._records = make([dynamic]^H3_Record)
	h3_test_record_blocks(l)
}

h3_bare_listener_free :: proc(l: ^H3_Server) {
	for len(l._records) > 0 {
		h3_record_free(l, l._records[0])
	}
	delete(l._records)
	delete(l._handlers)
	budget.block_pool_destroy(&l._blocks)
}

// The handler answers, then cancels or fails its exchange before the capsule
// takes the answer (in the same run, or a later one): the capsule is told the
// request failed (it resets the stream, no HEADERS frame), and the record's
// fields never point into the exchange's freed head storage.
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
		// The handler answers on one pass and ends the exchange on the next,
		// both before the capsule looks at the request again.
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

// h3_tunnel_accept copies its headers: a value the caller frees right after
// the call is not what the capsule reads when it takes the answer.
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
			c.accept = h3_tunnel_accept(l, request.id, 200, []http.Header{{"X-Note", string(value)}}, &c.tunnel)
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

// A socket that cannot be duplicated reports the system's code, not a bare
// a Platform_Error (docs/errors.md, row 20).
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

// A client may split its cookie field into one field per crumb (RFC 9114
// section 4.2.1): the record's copy of the request joins them with "; ", in
// field order and at the place of the first.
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

// A record that cannot be listed is not opened: nothing would ever find or
// free it, and its handler would count against its connection for good.
@(test)
h3_record_open_survives_a_refused_append :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	h3_test_record_blocks(&l)
	defer budget.block_pool_destroy(&l._blocks)
	state := Fail_Allocator {
		backing = context.allocator,
		fail_at = 1,
	}
	l._records = make([dynamic]^H3_Record, mem.Allocator{fail_allocate, &state})
	defer delete(l._records)
	defer delete(l._handlers)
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

// What a closed request reads for each reason the capsule released it with
// (h3_release_error), and for the ends that are no reset.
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

// An empty cookie field is no cookie-pair (RFC 6265 section 4.2.1): the join
// skips it, and a request whose cookie fields are all empty has none.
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

// A bare listener whose capsule holds one connection, numbered
// H3_MARK_CONNECTION, so the marks the facade makes can be read.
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

// Whether the facade marked the probe's connection since the last call, and
// asked for another step: then clears both.
h3_marked :: proc(l: ^H3_Server, m: ^H3_Mark_Probe) -> bool {
	marked := m.live.marked && l._again
	m.live.marked = false
	l._again = false

	return marked
}

// A request of the probe's connection, its record opened by h3_on_request.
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

// An answer marks the request's connection, as does a change of its rate:
// h3_respond, h3_tunnel_accept and h3_response_min_rate. Polling a handler
// that has not answered marks nothing, so a held request costs its
// connection no service of its own.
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

		testing.expect_value(t, h3_response_min_rate(l, rec.request.id, -1), nil)
		testing.expect(t, h3_marked(l, &m), "a response rate")

		x: Exchange_Body
		defer exchange_destroy(&x)
		testing.expect(t, exchange_init(&x, .GET) == nil, "init")
		testing.expect(t, exchange_respond(&x, {status = 200, content_length = 0}) == nil, "head")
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
		testing.expect_value(t, h3_tunnel_accept(l, accepted.request.id, 200, nil, &view), nil)
		testing.expect(t, h3_marked(l, &m), "a tunnel accepted")
	})
}

// A handler run outside the capsule's look (a Deferred completion, a yield,
// its request's close) marks the connection, whatever it did; so does a
// handler that finished, whose place a request of the connection may be
// waiting for, and the record freed after it.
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

		// The capsule releases the request: the handler's closed run returns
		// .Done and the record goes.
		h3_on_release(l, &r)
		_ = h3_marked(l, &m)
		testing.expect(t, h3_run_changed(l), "the closed run")
		testing.expect_value(t, len(l._records), 0)
		testing.expect(t, h3_marked(l, &m), "a handler finished")

		// A handler that finishes in the capsule's own look at its request.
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

// Every tunnel call that changes what the capsule sends or parses marks the
// tunnel's connection: a read that made room, a write, finish, reset,
// attach, a wake-up already due, a wake-up the listener found due, and a
// step that yields to run again.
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
			_ = h3_tunnel_accept(l, request.id, 200, nil, &view)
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

		// No runtime: any deadline set reads as passed.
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

// A response body the capsule found empty marks its connection once it
// moves, whoever moved it: the capsule then pulls again. A chunk the capsule
// pulled marks it too, so the rest follows on the next step.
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
		testing.expect(t, exchange_respond(&x, {status = 200, content_length = 3}) == nil, "head")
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

		// Fed outside its handler's run, as another request's handler may.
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

// listeners zero is one; more than the runtime has workers, or negative, is
// refused (zero); the root Server's default is one per worker only on Linux.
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

// h3_forward takes a datagram only for a listener that is running: for one
// that never started or that left, or before the table exists, it says no,
// and the listener that received the datagram answers it.
@(test)
h3_forward_refuses_a_listener_that_is_not_running :: proc(t: ^testing.T) {
	first := new(H3_Server)
	defer free(first)
	packet := [4]u8{0x40, 1, 2, 3}

	testing.expect(t, !h3_forward(first, 1, packet[:], {}, {}), "no table yet")

	shards: [3]^H3_Server
	first._first = first
	first._shards = shards[:]
	shards[0] = first
	testing.expect(t, !h3_forward(first, 1, packet[:], {}, {}), "never started")
	testing.expect(t, !h3_forward(first, 2, packet[:], {}, {}), "left")
}

// h3_address_count sums the address's peers over the port's other running
// listeners, not the asking one's own.
@(test)
h3_address_count_sums_the_other_listeners :: proc(t: ^testing.T) {
	listeners: [3]H3_Server
	shards: [4]^H3_Server
	here := net.Endpoint{net.IP4_Address{10, 0, 0, 1}, 1000}
	there := net.Endpoint{net.IP4_Address{10, 0, 0, 2}, 1000}
	mark := quic.listener_address_mark(here.address)
	conns := make([]quic.Server_Conn, 6)
	defer delete(conns)
	// Each listener's two connections: at here, or one at there for the
	// second listener.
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

// A listener whose earliest timer is due on every resume, each time a later
// one (many paced connections, each serviced in turn), steps again every time;
// one timer left due, its time unmoved, gets H3_DUE_YIELDS steps before the
// listener sleeps.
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

// h3_thread_buffers_release frees what the calling thread took for HTTP/3:
// its datagram scratch, its UDP batch and its handshake preview, which a
// thread not of core:thread keeps until then.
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

// A wake marks the connections whose requests work on another thread may
// have changed, those with a record, and walks no table: an idle
// connection stays out of the next pass. Before, every connection was
// marked, a walk of the table for each wake.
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
		// Out of the ready set, due later.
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

// A request that finds no record block left is answered 503 without a
// record (plan 148, 4.4), as one past the handler cap is; a record freed
// gives its block to the next request.
@(test)
h3_request_refused_503_when_no_record_block_is_left :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	l._handler = proc(_: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
		return .Waiting
	}
	region, failed := mem.alloc_bytes(REQUEST_BLOCK_BYTES, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	defer mem.free_bytes(region)
	// The pool poisons the blocks given back; the memory outlives it.
	defer sanitizer.address_unpoison(region)
	fixed := budget.block_pool_init_fixed(&l._blocks, region, REQUEST_BLOCK_BYTES, 1, nil)
	assert(fixed == .None)
	defer budget.block_pool_destroy(&l._blocks)
	l._records = make([dynamic]^H3_Record)
	defer delete(l._records)
	defer delete(l._handlers)
	requests: [3]http3.Server_Request
	response: http3.Server_Response

	for &r, i in requests {
		r.connection = u64(1 + i)
		r.method, r.target, r.authority, r.scheme = "GET", "/x", "synthetic.invalid", "https"
	}

	testing.expect_value(t, h3_on_request(&l, &requests[0], &response), http3.Response_Status.Pending)
	testing.expect(t, requests[0].user_data != nil, "the first request has its record")
	testing.expect_value(t, h3_on_request(&l, &requests[1], &response), http3.Response_Status.Ready)
	testing.expect_value(t, response.status, 503)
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

// A freed record's blocks go back to the pool wiped: the copies of its
// request's head, Authorization and Cookie among them, are not left in
// request.block for the next taker.
@(test)
h3_record_blocks_go_back_wiped :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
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
	defer delete(l._handlers)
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
	testing.expect_value(t, h3_record_fields(rec, {{"Set-Cookie", "c=3"}}, 3, 200, "GET", true), nil)
	h3_record_free(&l, rec)
	testing.expect_value(t, budget.block_pool_out(&l._blocks), 0)
	sanitizer.address_unpoison(region)
	testing.expect(t, mem.check_zero(region[budget.ARENA_BLOCK_HEADER:]), "the block went back holding the record's copies")
}

// A record's largest allocation takes a request.large slot of
// Server_Config.request_bytes: h3_record_request_bytes is the least that
// holds it at the field limits, and a server with HTTP/3 refuses less
// (.Invalid_Config) instead of answering 503 to requests its limits admit.
@(test)
h3_record_request_bytes_bound_the_server_config :: proc(t: ^testing.T) {
	least := h3_record_request_bytes({})
	testing.expect_value(t, least % REQUEST_BLOCK_BYTES, 0)
	testing.expect(t, least <= SERVER_DEFAULT_REQUEST_BYTES, "the defaults fit the default")
	// Two sections of 16 KiB, the join's separators, the header and alignment.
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

h3_test_no_certificate :: proc(hello: ^Client_Hello_Info, user: rawptr) -> ^Certificate {
	return nil
}

// The record blocks of a listener built by hand, as h3_server_open makes
// them for one begun on its own.
h3_test_record_blocks :: proc(l: ^H3_Server) {
	initialized := budget.block_pool_init(
		&l._blocks,
		{ block_bytes = REQUEST_BLOCK_BYTES, keep = H3_RECORD_SPARES, backing = context.allocator },
	)
	assert(initialized == .None)
}

// Refuses every allocation, as an exhausted allocator does.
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

// A handler the listener cannot count, because its allocator refused the
// count's room, does not start: the record is refused, so the per-connection
// handler cap (the Rapid Reset defense) stays closed under memory pressure.
// Before, the failed insert was dropped, the record was marked counted, and
// no handler on that connection was counted again.
@(test)
h3_handler_cap_fails_closed_when_the_count_cannot_be_kept :: proc(t: ^testing.T) {
	l: H3_Server
	l._config.allocator = refusing_allocator()
	rec := H3_Record { connection = 7 }
	testing.expect(t, !h3_handler_started(&l, &rec), "a handler started that the cap did not count")
	testing.expect(t, !rec.counted)
	testing.expect_value(t, h3_connection_handlers(&l, 7), 0)
}

// A client that closes connections while their handlers still run, and
// opens new ones, cannot grow the listener's records past what a full table
// holds: the handlers started and not finished count over every connection,
// closed ones included, and a request past h3_handlers_max is answered 503
// without a record. Before, each connection's cap began again at zero, and
// every closed connection left its handlers' records behind.
@(test)
h3_handlers_are_bounded_across_closed_connections :: proc(t: ^testing.T) {
	l: H3_Server
	l._self = &l
	l._config.allocator = context.allocator
	l._config.max_connections = 2
	l._config.max_request_streams = 3
	h3_test_record_blocks(&l)
	defer budget.block_pool_destroy(&l._blocks)
	testing.expect_value(t, h3_handlers_max(l._config), 6)
	l._handler = proc(_: ^H3_Server, request: ^H3_Request, _: rawptr) -> Resume_Result {
		// Backend work that outlives its request.
		return .Waiting
	}
	l._records = make([dynamic]^H3_Record)
	defer {
		for len(l._records) > 0 {
			h3_record_free(&l, l._records[0])
		}
		testing.expect_value(t, l._started, 0)
		delete(l._records)
		delete(l._handlers)
	}
	requests: [7]http3.Server_Request
	response: http3.Server_Response

	// Two connections, each at its own cap, each closed: their requests are
	// released while the handlers run on.
	for &r, i in requests[:6] {
		r.connection = u64(1 + i / 3)
		r.method, r.target, r.authority, r.scheme = "GET", "/x", "synthetic.invalid", "https"
		testing.expect_value(t, h3_on_request(&l, &r, &response), http3.Response_Status.Pending)
		h3_on_release(&l, &r)
	}

	testing.expect_value(t, len(l._records), 6)
	// A third connection's first request finds the listener full.
	third := &requests[6]
	third.connection = 3
	third.method, third.target, third.authority, third.scheme = "GET", "/x", "synthetic.invalid", "https"
	response = {}
	testing.expect_value(t, h3_on_request(&l, third, &response), http3.Response_Status.Ready)
	testing.expect_value(t, response.status, 503)
	testing.expect(t, third.user_data == nil, "the refused request has a record")
	testing.expect_value(t, len(l._records), 6)

	// A handler that finishes makes room again.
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

// A handler that looks up its own record, another live one and a freed one.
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

// A handler's own record is found without a scan of the listener's records
// (H3_Server._handling), and only while its handler runs; a record that is
// not running is found by the scan, a freed one is not found, and a running
// record that is freed is no longer the running one.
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
	// The inner handler frees other, a third record, during the nested run.
	free_other:          bool,
	after:               ^H3_Record,
	inner_saw:           ^H3_Record,
}

// The outer record's handler runs the inner record's handler (a nested
// h3_record_run), then notes which record the listener names as running.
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

// A nested run restores the outer running record (H3_Server._handling) when
// it returns, so the outer handler still finds its record without a scan;
// when a record was freed during the nested run (here a third one), the outer
// record is not restored (it could have been the one freed) and lookups go
// through the scan.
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
