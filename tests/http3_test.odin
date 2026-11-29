package async

import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import http "http"
import exchange "http/exchange"
import http3 "http/v3"

// Zero fields take the capsule's defaults; set fields pass through; what the
// capsule would refuse is refused before binding.
@(test)
h3_listen_config_resolves_defaults :: proc(t: ^testing.T) {
	store := (^Credential_Store)(uintptr(8))
	endpoint := net.Endpoint{net.IP4_Loopback, 0}
	live, valid := h3_listen_config_resolve({endpoint = endpoint, credentials = store})
	testing.expect(t, valid, "endpoint and credentials suffice")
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
	testing.expect(t, live.endpoint == endpoint && live.credentials == store)
	testing.expect(t, live.on_request == nil && live.early_request_policy == nil, "the facade installs its callbacks at begin")

	live, valid = h3_listen_config_resolve(
		{
			endpoint = endpoint,
			credentials = store,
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
	live, valid = h3_listen_config_resolve({endpoint = endpoint, credentials = store, receive_buffer_bytes = H3_RECEIVE_BUFFER_OFF})
	testing.expect(t, valid, "the receive buffer left to the system")
	testing.expect_value(t, http3.listener_receive_buffer(live), 0)

	for bad in ([]H3_Listener_Config {
			{endpoint = endpoint},
			{credentials = store},
			{endpoint = endpoint, credentials = store, max_connections = 257},
			{endpoint = endpoint, credentials = store, max_connections = -1},
			{endpoint = endpoint, credentials = store, request_timeout = -time.Second},
			{endpoint = endpoint, credentials = store, handshake_timeout = -time.Second},
			{endpoint = endpoint, credentials = store, max_request_body_bytes = -1},
			{endpoint = endpoint, credentials = store, max_request_body_bytes = http.MAX_BODY_SIZE + 1},
			{endpoint = endpoint, credentials = store, max_request_fields = 1000},
			{endpoint = endpoint, credentials = store, idle = {timeout = time.Second, disable = true}},
			{endpoint = {net.IP4_Loopback, 70000}, credentials = store},
			{endpoint = endpoint, credentials = store, receive_buffer_bytes = -2},
			{endpoint = endpoint, credentials = store, receive_buffer_bytes = H3_MAX_RECEIVE_BUFFER_BYTES + 1},
			{endpoint = endpoint, credentials = store, response_rate_grace = -time.Second},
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
}

// The calls refuse a listener that never began, and begin refuses bad
// arguments without touching the listener.
@(test)
h3_calls_refuse_a_listener_that_never_began :: proc(t: ^testing.T) {
	l: H3_Listener
	_, error := h3_request_read(&l, {}, nil)
	testing.expect_value(t, error.kind, Error_Kind.Not_Initialized)
	x: exchange.Exchange
	testing.expect_value(t, h3_respond(&l, {}, &x).kind, Error_Kind.Not_Initialized)
	_, error = h3_request_defer(&l, {})
	testing.expect_value(t, error.kind, Error_Kind.Not_Initialized)
	tunnel: H3_Server_Tunnel
	_, error = h3_tunnel_read(&tunnel, nil)
	testing.expect_value(t, error.kind, Error_Kind.Not_Initialized)
	_, error = h3_tunnel_write(&tunnel, nil)
	testing.expect_value(t, error.kind, Error_Kind.Not_Initialized)
	testing.expect_value(t, h3_tunnel_finish(&tunnel).kind, Error_Kind.Not_Initialized)
	bytes, fin := h3_tunnel_readable(&tunnel)
	testing.expect(t, bytes == 0 && !fin)
	testing.expect_value(t, h3_tunnel_writable(&tunnel), 0)
	h3_tunnel_reset(&tunnel, 0x10c)
	h3_tunnel_attach(&tunnel, nil, nil)
	testing.expect_value(t, h3_listener_port(&l), 0)
	testing.expect_value(t, h3_listener_resume(&l), Resume_Result.Done)
	h3_listener_wake(&l)
	testing.expect_value(t, h3_listener_cancel(&l), Resume_Result.Done)
	h3_listener_destroy(&l)
	testing.expect(t, h3_request_trailers(&l, {}) == nil)

	handler := proc(_: ^H3_Listener, _: ^H3_Request, _: rawptr) -> Resume_Result {return .Done}
	testing.expect_value(t, h3_listener_begin(nil, nil, {}, handler, nil).kind, Error_Kind.Invalid_Config)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}).kind == .None)
	defer destroy(&r)
	task: Task
	task.runtime = &r
	testing.expect_value(t, h3_listener_begin(&l, &task, {}, nil, nil).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, h3_listener_begin(&l, &task, {}, handler, nil).kind, Error_Kind.Wrong_Task)
	testing.expect(t, l._self == nil, "nothing kept")
}

// The rate a handler sets with h3_response_min_rate reaches the capsule's
// request when the answer is handed over.
@(test)
h3_response_min_rate_reaches_the_capsule :: proc(t: ^testing.T) {
	l: H3_Listener
	l._self = &l
	l._config.allocator = context.allocator
	l._handler = proc(_: ^H3_Listener, _: ^H3_Request, _: rawptr) -> Resume_Result {return .Waiting}
	rec := new(H3_Record)
	defer free(rec)
	rec.listener = &l
	rec.answered = true
	rec.status = 200
	rec.rate_override = -1
	r: http3.Server_Request
	r.user_data = rec
	response: http3.Server_Response
	testing.expect_value(t, h3_on_request(&l, &r, &response), http3.Response_Status.Ready)
	testing.expect_value(t, r.response_min_rate, -1)
	testing.expect_value(t, response.status, 200)
}

// Rapid Reset at the facade: a connection never has more than
// H3_CONNECTION_HANDLERS handlers started and not finished. A request past
// that waits without a record, and starts once a handler of its connection
// returned .Done; other connections are not held back.
@(test)
h3_handlers_per_connection_stay_within_the_stream_limit :: proc(t: ^testing.T) {
	starts := 0
	l: H3_Listener
	l._self = &l
	l._config.allocator = context.allocator
	l._user = &starts
	l._handler = proc(_: ^H3_Listener, request: ^H3_Request, user: rawptr) -> Resume_Result {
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
	requests := make([]http3.Server_Request, H3_CONNECTION_HANDLERS + 2)
	defer delete(requests)
	response: http3.Server_Response
	for &r, i in requests {
		r.connection = 7
		if i == len(requests) - 1 {
			r.connection = 8
		}
		testing.expect_value(t, h3_on_request(&l, &r, &response), http3.Response_Status.Pending)
	}
	testing.expect_value(t, starts, H3_CONNECTION_HANDLERS + 1)
	testing.expect_value(t, h3_connection_handlers(&l, 7), H3_CONNECTION_HANDLERS)
	testing.expect_value(t, h3_connection_handlers_scan(&l, 7), H3_CONNECTION_HANDLERS)
	testing.expect_value(t, h3_connection_handlers(&l, 8), h3_connection_handlers_scan(&l, 8))
	waiting := &requests[H3_CONNECTION_HANDLERS]
	testing.expect(t, waiting.user_data == nil, "the request past the limit has no record")
	// Its stream was reset: the capsule releases it with no record to close.
	first := &requests[0]
	h3_on_release(&l, first)
	testing.expect_value(t, h3_on_request(&l, waiting, &response), http3.Response_Status.Pending)
	testing.expect(t, waiting.user_data == nil, "a reset request whose handler still runs keeps its place")
	// Its handler returns .Done: the waiting request starts.
	l._handler = proc(_: ^H3_Listener, request: ^H3_Request, _: rawptr) -> Resume_Result {
		return .Done if request.closed else .Waiting
	}
	testing.expect(t, h3_run_changed(&l))
	l._handler = proc(_: ^H3_Listener, request: ^H3_Request, user: rawptr) -> Resume_Result {
		if request.user == nil {
			(cast(^int)user)^ += 1
			request.user = user
		}
		return .Waiting
	}
	testing.expect_value(t, h3_connection_handlers(&l, 7), H3_CONNECTION_HANDLERS - 1)
	testing.expect_value(t, h3_connection_handlers_scan(&l, 7), H3_CONNECTION_HANDLERS - 1)
	testing.expect_value(t, h3_on_request(&l, waiting, &response), http3.Response_Status.Pending)
	testing.expect(t, waiting.user_data != nil, "the waiting request started")
	testing.expect_value(t, starts, H3_CONNECTION_HANDLERS + 2)
	testing.expect_value(t, h3_connection_handlers(&l, 7), h3_connection_handlers_scan(&l, 7))
}

@(private = "file")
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
	l: H3_Listener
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

@(private = "file")
H3_Watch_Probe :: struct {
	r:           Runtime,
	task:        Task,
	l:           H3_Listener,
	store:       ^Credential_Store,
	begun:       bool,
	begin_error: Error,
	resumes:     int,
	yields:      int,
	ended:       bool,
	error:       Error,
	kept:        bool,
	cleared:     bool,
	done:        sync.Sema,
}

// The listener's watched socket closed under it: the wait fails, and the
// listener closes instead of yielding in a loop. It stays a listener until
// h3_listener_destroy, which clears h3_listener_failure with the rest.
@(test)
h3_listener_ends_when_its_wait_fails :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	p := new(H3_Watch_Probe)
	defer free(p)
	store, loaded := credential_store_from_pem(
		#load("../tests/e2e/http/v3/testdata/rsa2048-valid.pem"),
		#load("../tests/e2e/http/v3/testdata/rsa2048.pem"),
		context.allocator,
	)
	testing.expectf(t, loaded.kind == .None, "credentials: %v", loaded)
	p.store = store
	testing.expect(t, init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 8}).kind == .None)
	testing.expect(t, start(&p.r).kind == .None)
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Watch_Probe)data
			if !p.begun {
				p.begun = true
				config := H3_Listener_Config {
					endpoint    = {net.IP4_Loopback, 0},
					credentials = p.store,
				}
				handler :: proc(l: ^H3_Listener, request: ^H3_Request, user: rawptr) -> Resume_Result {
					return .Done
				}
				p.begin_error = h3_listener_begin(&p.l, &p.task, config, handler, nil)
				if p.begin_error.kind != .None {
					return .Done
				}
				_ = close(p.l._watch)
			}
			p.resumes += 1
			if p.resumes > 200 {
				h3_listener_destroy(&p.l)
				return .Done
			}
			result := h3_listener_resume(&p.l)
			switch result {
			case .Yield:
				p.yields += 1
			case .Done:
				p.ended = true
				p.error = h3_listener_failure(&p.l).error
				p.kept = p.l._self == &p.l
				h3_listener_destroy(&p.l)
				p.cleared = h3_listener_failure(&p.l).error.kind == .None && p.l._self == nil
			case .Waiting:
			}
			return result
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			h3_listener_destroy(&(cast(^H3_Watch_Probe)data).l)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Watch_Probe)data).done)},
	}
	testing.expect(t, spawn(&p.r, &p.task).kind == .None)
	finished := sync.sema_wait_with_timeout(&p.done, 10 * time.Second)
	testing.expect(t, finished, "the listener task finished")
	if !finished {
		_ = cancel(&p.r, &p.task)
		_ = sync.sema_wait_with_timeout(&p.done, 5 * time.Second)
	}
	testing.expect_value(t, p.begin_error.kind, Error_Kind.None)
	testing.expectf(t, p.ended, "the listener ended (%d resumes, %d yields)", p.resumes, p.yields)
	testing.expectf(t, p.yields <= 4, "yielded %d times", p.yields)
	testing.expectf(t, p.error.kind != .None, "h3_listener_failure says why: %v", p.error)
	testing.expect(t, p.kept, "the failed listener stays until h3_listener_destroy")
	testing.expect(t, p.cleared, "h3_listener_destroy clears it, its error included")
	testing.expect(t, wait_idle(&p.r).kind == .None)
	shutdown(&p.r)
	testing.expect(t, join(&p.r).kind == .None)
	testing.expect(t, destroy(&p.r).kind == .None)
	testing.expect(t, credential_store_destroy(store).kind == .None)
}

@(private = "file")
H3_Cancel_Probe :: struct {
	r:           Runtime,
	task:        Task,
	l:           H3_Listener,
	store:       ^Credential_Store,
	begin_error: Error,
	cancelled:   Resume_Result,
	kept:        bool,
	resumed:     Resume_Result,
	waiting:     bool,
	freed:       bool,
	began:       sync.Sema,
	done:        sync.Sema,
}

// h3_listener_cancel, the task's on_cancel, closes the listener at once and
// leaves it for h3_listener_destroy, which on_done calls: the listener stays
// valid in between and its resume says .Done.
@(test)
h3_listener_cancel_closes_and_destroy_frees :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	p := new(H3_Cancel_Probe)
	defer free(p)
	store, loaded := credential_store_from_pem(
		#load("../tests/e2e/http/v3/testdata/rsa2048-valid.pem"),
		#load("../tests/e2e/http/v3/testdata/rsa2048.pem"),
		context.allocator,
	)
	testing.expectf(t, loaded.kind == .None, "credentials: %v", loaded)
	p.store = store
	testing.expect(t, init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 8}).kind == .None)
	testing.expect(t, start(&p.r).kind == .None)
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Cancel_Probe)data
			if p.l._self == nil {
				config := H3_Listener_Config {
					endpoint    = {net.IP4_Loopback, 0},
					credentials = p.store,
				}
				handler :: proc(l: ^H3_Listener, request: ^H3_Request, user: rawptr) -> Resume_Result {
					return .Done
				}
				p.begin_error = h3_listener_begin(&p.l, &p.task, config, handler, nil)
				if p.begin_error.kind != .None {
					sync.post(&p.began)
					return .Done
				}
			}
			result := h3_listener_resume(&p.l)
			// Cancel once the listener waits on its socket: a cancelled task's
			// wait fails, and the listener would close itself instead.
			if result == .Waiting && !p.waiting {
				p.waiting = true
				sync.post(&p.began)
			}
			return result
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Cancel_Probe)data
			p.cancelled = h3_listener_cancel(&p.l)
			p.kept = p.l._self == &p.l
			p.resumed = h3_listener_resume(&p.l)
			return p.cancelled
		},
		on_done = proc(data: rawptr) {
			p := cast(^H3_Cancel_Probe)data
			h3_listener_destroy(&p.l)
			p.freed = p.l._self == nil
			sync.post(&p.done)
		},
	}
	testing.expect(t, spawn(&p.r, &p.task).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.began, 10 * time.Second), "the listener began")
	testing.expect_value(t, p.begin_error.kind, Error_Kind.None)
	testing.expect_value(t, cancel(&p.r, &p.task).kind, Error_Kind.None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 10 * time.Second), "the listener task finished")
	testing.expect_value(t, p.cancelled, Resume_Result.Done)
	testing.expect(t, p.kept, "the listener stays until h3_listener_destroy")
	testing.expect_value(t, p.resumed, Resume_Result.Done)
	testing.expect(t, p.freed, "h3_listener_destroy zeroed the listener")
	testing.expect(t, wait_idle(&p.r).kind == .None)
	shutdown(&p.r)
	testing.expect(t, join(&p.r).kind == .None)
	testing.expect(t, destroy(&p.r).kind == .None)
	testing.expect(t, credential_store_destroy(store).kind == .None)
}
