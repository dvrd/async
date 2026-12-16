package async

import "base:sanitizer"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import budget "budget"
import http "http"
import hpack "http/hpack"
import http2 "http/v2"
import "base:runtime"
import "core:log"
import owned "owned"
import rt "runtime"

@(test)
h2_server_default_limits_are_valid :: proc(t: ^testing.T) {
	testing.expect_value(t, http2.limits_validate(H2_SERVER_DEFAULT_LIMITS), nil)
	testing.expect_value(t, H2_SERVER_DEFAULT_LIMITS.streams, 100)
	testing.expect_value(t, H2_SERVER_DEFAULT_LIMITS.reserved_streams, 0)
	testing.expect_value(t, H2_SERVER_DEFAULT_LIMITS.work_per_feed, 32768)
}

// A zero configuration takes every default.
@(test)
h2_server_config_defaults :: proc(t: ^testing.T) {
	config, limits, valid := h2_server_config_resolve({})
	testing.expect(t, valid)
	testing.expect_value(t, limits, H2_SERVER_DEFAULT_LIMITS)
	testing.expect(t, config.allocator.procedure != nil)
	testing.expect_value(t, config.ingress_bytes, 16 * mem.Kilobyte)
	testing.expect_value(t, config.idle_timeout, 5 * time.Second)
	testing.expect_value(t, config.settings_timeout, 10 * time.Second)
	testing.expect_value(t, config.body_timeout, 30 * time.Second)
	testing.expect_value(t, config.response_timeout, 5 * time.Second)
	testing.expect_value(t, config.idle_timeout, H2_DEFAULT_IDLE_TIMEOUT)
	testing.expect_value(t, config.body_timeout, H2_DEFAULT_BODY_TIMEOUT)
	testing.expect_value(t, config.body_min_rate, H2_DEFAULT_BODY_MIN_RATE)
	testing.expect_value(t, config.body_rate_grace, H2_DEFAULT_BODY_RATE_GRACE)
	testing.expect_value(t, config.response_timeout, H2_DEFAULT_RESPONSE_TIMEOUT)
	testing.expect_value(t, config.response_idle_timeout, 5 * time.Minute)
	testing.expect_value(t, config.response_idle_timeout, H2_DEFAULT_RESPONSE_IDLE_TIMEOUT)
	testing.expect_value(t, config.max_request_body_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, config.limits, limits)
}

@(test)
h2_server_config_rejects_invalid_settings :: proc(t: ^testing.T) {
	broken := H2_SERVER_DEFAULT_LIMITS
	broken.frame_payload_bytes = 0
	small_pool := H2_SERVER_DEFAULT_LIMITS
	small_pool.retained_body_bytes = small_pool.frame_payload_bytes - 1
	for config in ([]H2_Server_Config {
			{ingress_bytes = 8},
			{ingress_bytes = -1},
			{idle_timeout = -time.Second},
			{settings_timeout = -time.Second},
			{body_timeout = -time.Second},
			{body_rate_grace = -time.Second},
			{response_timeout = -time.Second},
			{response_idle_timeout = -time.Second},
			{max_connection_duration = -time.Second},
			{max_request_body_bytes = -1},
			{max_request_body_bytes = http.MAX_BODY_SIZE + 1},
			{limits = broken},
			{limits = small_pool},
		}) {
		_, _, valid := h2_server_config_resolve(config)
		testing.expectf(t, !valid, "%v is invalid", config)
	}
}

// A managed scope lowers the stream allowance to its stream limit and scales
// the body buffers with it (Saba h2_begin).
@(test)
h2_server_config_follows_a_managed_scope :: proc(t: ^testing.T) {
	scope, error := budget.create_root({bytes = 1 << 30, streams = 10, jobs = 1})
	testing.expect_value(t, error, budget.Scope_Error.None)
	defer budget.release_scope(&scope)

	_, limits, valid := h2_server_config_resolve({scope = scope})
	testing.expect(t, valid)
	testing.expect_value(t, limits.streams, 10)
	testing.expect_value(t, limits.body_chunks, 20)
	testing.expect_value(t, limits.retained_body_bytes, 2 * 10 * 16384)

	// A scope that allows more streams than the limits keeps the limits'.
	wide, wide_error := budget.create_root({bytes = 1 << 30, streams = 1000, jobs = 1})
	testing.expect_value(t, wide_error, budget.Scope_Error.None)
	defer budget.release_scope(&wide)
	_, kept, kept_valid := h2_server_config_resolve({scope = wide})
	testing.expect(t, kept_valid)
	testing.expect_value(t, kept.streams, 100)
}

// Names are lowercased, connection fields and content-length dropped, and
// content-length written from the head.
@(test)
h2_response_fields_filter_and_add_content_length :: proc(t: ^testing.T) {
	fields: [8]hpack.Field
	names: [256]u8
	headers := []http.Header {
		{"Content-Type", "text/plain"},
		{"Connection", "close"},
		{"Content-Length", "99"},
		{"Transfer-Encoding", "chunked"},
		{"X-Custom", "Value"},
	}
	result, ok := h2_response_fields(fields[:], names[:], 200, headers, 5, true, "GET")
	testing.expect(t, ok)
	testing.expect_value(t, len(result), 4)
	if len(result) == 4 {
		testing.expect_value(t, result[0].name, ":status")
		testing.expect_value(t, result[0].value, "200")
		testing.expect_value(t, result[1].name, "content-type")
		testing.expect_value(t, result[1].value, "text/plain")
		testing.expect_value(t, result[2].name, "x-custom")
		testing.expect_value(t, result[2].value, "Value")
		testing.expect_value(t, result[3].name, "content-length")
		testing.expect_value(t, result[3].value, "5")
	}
}

// HEAD keeps the representation's length; 204 and 304 carry none, nor does a
// head of unknown length (-1).
@(test)
h2_response_fields_content_length_rules :: proc(t: ^testing.T) {
	fields: [4]hpack.Field
	names: [64]u8
	for item in ([]struct {
			status: int,
			length: i64,
			method: string,
			want:   bool,
		} {
			{200, 10, "HEAD", true},
			{200, 0, "GET", true},
			{200, -1, "GET", false},
			{204, 0, "GET", false},
			{304, 10, "GET", false},
		}) {
		result, ok := h2_response_fields(fields[:], names[:], item.status, nil, item.length, true, item.method)
		testing.expect(t, ok)
		has := false
		for field in result {
			has = has || field.name == "content-length"
		}
		testing.expectf(t, has == item.want, "%v: content-length %v", item, has)
	}
}

// Trailers (status 0) carry no :status, and a section that does not fit fails.
@(test)
h2_response_fields_trailers_and_overflow :: proc(t: ^testing.T) {
	fields: [3]hpack.Field
	names: [32]u8
	result, ok := h2_response_fields(fields[:], names[:], 0, []http.Header{{"Grpc-Status", "0"}}, -1, false)
	testing.expect(t, ok)
	testing.expect_value(t, len(result), 1)
	if len(result) == 1 {
		testing.expect_value(t, result[0].name, "grpc-status")
	}

	_, too_many := h2_response_fields(fields[:], names[:], 200, []http.Header{{"a", "1"}, {"b", "2"}, {"c", "3"}}, -1, false)
	testing.expect(t, !too_many)
	_, too_long := h2_response_fields(fields[:], names[:], 200, []http.Header{{"a-very-long-header-name-indeed-yes", "1"}}, -1, false)
	testing.expect(t, !too_long)
}

// h2_respond's check: a head is .Capacity when the field buffers are one
// field or one octet too small for it, or its section passes the connection's
// header_fields or header_list_bytes by one; it fits at each bound. The head
// is :status, x-a, content-length and date: 4 fields, 36 octets of names
// (3 + 3 + 1 + 29), a section of 190 octets (42 + 36 + 47 + 65).
@(test)
h2_response_head_check_refuses_a_head_past_the_bounds :: proc(t: ^testing.T) {
	d := new(H2_Driver)
	defer free(d)
	fields: [4]hpack.Field
	names: [36]u8
	head := http.Response_Head{status = 200, headers = {{"x-a", "1"}}, content_length = 0}
	roomy := H2_Limits{header_fields = 128, header_list_bytes = 16384}

	d.fields, d.names, d.limits = fields[:], names[:], roomy
	testing.expect_value(t, h2_response_head_check(d, head, "GET"), nil)
	d.fields = fields[:3]
	testing.expect_value(t, h2_response_head_check(d, head, "GET"), Error(.Capacity))
	d.fields, d.names = fields[:], names[:35]
	testing.expect_value(t, h2_response_head_check(d, head, "GET"), Error(.Capacity))

	d.names = names[:]
	d.limits.header_fields = 4
	testing.expect_value(t, h2_response_head_check(d, head, "GET"), nil)
	d.limits.header_fields = 3
	testing.expect_value(t, h2_response_head_check(d, head, "GET"), Error(.Capacity))
	d.limits = roomy
	d.limits.header_list_bytes = 190
	testing.expect_value(t, h2_response_head_check(d, head, "GET"), nil)
	d.limits.header_list_bytes = 189
	testing.expect_value(t, h2_response_head_check(d, head, "GET"), Error(.Capacity))
}

// A final response carries the date it is given (RFC 9110 section 6.6.1),
// unless the handler gave one; a 1xx and trailers never do.
@(test)
h2_response_fields_add_date_to_final_responses :: proc(t: ^testing.T) {
	fields: [6]hpack.Field
	names: [128]u8
	now := "Wed, 16 Dec 2026 08:49:37 GMT"
	result, ok := h2_response_fields(fields[:], names[:], 200, nil, 2, true, "GET", now)
	testing.expect(t, ok)
	testing.expect_value(t, len(result), 3)
	if len(result) == 3 {
		testing.expect_value(t, result[2].name, "date")
		testing.expect_value(t, result[2].value, now)
	}
	result, ok = h2_response_fields(fields[:], names[:], 200, []http.Header{{"Date", "Sun, 06 Nov 1994 08:49:37 GMT"}}, -1, false, "GET", now)
	testing.expect(t, ok)
	testing.expect_value(t, len(result), 2)
	if len(result) == 2 {
		testing.expect_value(t, result[1].value, "Sun, 06 Nov 1994 08:49:37 GMT")
	}
	result, ok = h2_response_fields(fields[:], names[:], 100, nil, -1, false, "GET", now)
	testing.expect(t, ok && len(result) == 1)
	result, ok = h2_response_fields(fields[:], names[:], 0, []http.Header{{"x", "1"}}, -1, false, "GET", now)
	testing.expect(t, ok && len(result) == 1)
	// No room left for the date field: the section does not fit.
	tight: [1]hpack.Field
	_, fits := h2_response_fields(tight[:], names[:], 200, nil, -1, false, "GET", now)
	testing.expect(t, !fits)
}

// A response's Date is the second that holds the driver's clock, read from
// the wall clock once a second: within the second it formatted, the field is
// the kept text (here one the wall clock could not give, so a read would
// show), and from the second's end, or on another runtime's clock, it is
// read and formatted again.
@(test)
h2_driver_date_reads_the_wall_clock_once_a_second :: proc(t: ^testing.T) {
	d: H2_Driver
	d.passing = true
	d.clock = {at = 5 * i64(time.Second), epoch = 3}

	before := time.time_add(time.now(), -50 * time.Millisecond)
	first := h2_driver_date(&d)
	after := time.now()
	early, late: [http.DATE_LENGTH]u8
	testing.expectf(t, first == http.date_format(early[:], before) || first == http.date_format(late[:], after), "date %q", first)
	testing.expect_value(t, d.date_until.epoch, d.clock.epoch)
	testing.expect(t, d.date_until.at > d.clock.at, "the second ends after the clock")
	testing.expect(t, d.date_until.at <= d.clock.at + i64(time.Second), "within a second")

	kept := "Sun, 06 Nov 1994 08:49:37 GMT"
	copy(d.date.text[:], kept)
	d.clock.at = d.date_until.at - 1
	testing.expect_value(t, h2_driver_date(&d), kept)

	d.clock.at = d.date_until.at
	testing.expect(t, h2_driver_date(&d) != kept, "the second ended: read again")

	copy(d.date.text[:], kept)
	d.clock.epoch += 1
	testing.expect(t, h2_driver_date(&d) != kept, "another runtime's clock: read again")
}

@(test)
h2_server_begin_checks_its_arguments :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	handler :: proc(server: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result {
		return .Done
	}
	s: H2_Server
	task := Task {
		runtime = &r,
	}
	stream: Stream

	testing.expect_value(t, h2_server_begin(nil, &task, &stream, {}, handler, nil), General_Error.Invalid_Config)
	testing.expect_value(t, h2_server_begin(&s, nil, &stream, {}, handler, nil), General_Error.Invalid_Config)
	testing.expect_value(t, h2_server_begin(&s, &task, nil, {}, handler, nil), General_Error.Invalid_Config)
	testing.expect_value(t, h2_server_begin(&s, &task, &stream, {}, nil, nil), General_Error.Invalid_Config)
	// The test thread runs no task.
	testing.expect_value(t, h2_server_begin(&s, &task, &stream, {}, handler, nil), .Wrong_Task)
}

// Calls on a server or tunnel that was never begun fail without touching
// anything.
@(test)
h2_calls_on_an_unbegun_server_fail :: proc(t: ^testing.T) {
	s: H2_Server
	buffer: [4]u8
	_, read := h2_request_read(&s, {}, buffer[:])
	testing.expect_value(t, read, .Not_Initialized)
	testing.expect_value(t, h2_respond(&s, {}, nil), .Not_Initialized)
	testing.expect_value(t, h2_respond_trailers(&s, {}, nil), .Not_Initialized)
	tunnel: H2_Tunnel
	testing.expect_value(t, h2_tunnel_accept(&s, {}, 200, nil, &tunnel), .Not_Initialized)
	testing.expect_value(t, h2_server_resume(&s), Resume_Result.Done)
	testing.expect_value(t, h2_server_cancel(&s), Resume_Result.Done)
	testing.expect_value(t, h2_server_stats(&s), H2_Server_Stats{})
	h2_server_shutdown(&s, {})
	h2_server_destroy(&s)

	_, tunnel_read := h2_tunnel_read(&tunnel, buffer[:])
	testing.expect_value(t, tunnel_read, .Not_Initialized)
	_, tunnel_write := h2_tunnel_write(&tunnel, buffer[:])
	testing.expect_value(t, tunnel_write, .Not_Initialized)
	testing.expect_value(t, h2_tunnel_finish(&tunnel), .Not_Initialized)
	testing.expect_value(t, h2_tunnel_writable(&tunnel), 0)
	bytes, fin := h2_tunnel_readable(&tunnel)
	testing.expect(t, bytes == 0 && !fin)
	h2_tunnel_reset(&tunnel, 8)
	h2_tunnel_attach(&tunnel, nil, nil)
}

@(test)
h2_earlier_picks_the_nearest_deadline :: proc(t: ^testing.T) {
	a := Deadline{at = 10, epoch = 1}
	b := Deadline{at = 20, epoch = 1}
	testing.expect_value(t, h2_earlier(a, b), a)
	testing.expect_value(t, h2_earlier(b, a), a)
	testing.expect_value(t, h2_earlier({}, b), b)
	testing.expect_value(t, h2_earlier(a, {}), a)
	testing.expect_value(t, h2_earlier({}, {}), Deadline{})
}

// h2_server_shutdown keeps the first call's deadline, epoch included, as
// server_shutdown and h3_server_shutdown do: the drain uses it as given.
@(test)
h2_server_shutdown_keeps_the_first_deadline :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	s._self = s
	s._driver.runtime = &r
	first := Deadline {
		at    = deadline_after(&r, time.Hour).at,
		epoch = r.epoch + 1,
	}
	h2_server_shutdown(s, first)
	h2_server_shutdown(s, deadline_after(&r, time.Second))
	testing.expect(t, h2_server_check_shutdown(s), "the shutdown is seen")
	testing.expect_value(t, s._drain, first)
}

// A tunnel's RST_STREAM goes to the tunnel (h2_tunnel_event), not to the
// server's own Reset_Event branch: the request it belongs to still fails with
// .Peer_Reset, not .Handle_Closed, once the server closes it.
@(test)
h2_server_reports_a_reset_tunnel_as_peer_reset :: proc(t: ^testing.T) {
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	s._self = s
	d := &s._driver
	tunnels: [1]^H2_Tunnel_State
	d.tunnels = tunnels[:]
	d.tunnels_high = len(d.tunnels)
	st := new(H2_Server_Stream)
	st.server = s
	defer free(st)
	st.handle = {stream_id = 1}
	requests := [1]^H2_Server_Stream{st}
	s._requests = requests[:]
	s._high = len(s._requests)
	by_slot: [1]^H2_Server_Stream
	h2_test_index(s, by_slot[:])
	state := new(H2_Tunnel_State)
	defer free(state)
	state.driver, state.handle, state.owner = d, st.handle, st
	tunnels[0] = state
	st.tunnel = state

	event := http2.Event_View {
		payload = http2.Reset_Event{stream = st.handle, code = .Cancel},
	}
	testing.expect(t, h2_driver_event_tunnel(d, event.payload) == state, "the tunnel takes its RST_STREAM")
	h2_tunnel_event(d, state, event)
	h2_server_outputs(s)
	testing.expect(t, st.request.closed && st.request.reset, "the request closed with a reset")
	testing.expect_value(t, h2_server_closed(st), Error(.Peer_Reset))
}

// The server's Reset_Event branch tells the engine's own reset of a request
// stream from the client's: the client's RST_STREAM closes the request
// .Peer_Reset; a trailer section the engine dropped for its size
// (ENHANCE_YOUR_CALM) is this side's bound, .Capacity; any other code the
// engine sent is the client's fault (a malformed trailer section, DATA past
// content-length), Protocol_Failed, never a reset the client did not send.
@(test)
h2_server_reports_the_engines_own_reset_by_its_cause :: proc(t: ^testing.T) {
	for sample in ([]struct {
			code:   http2.Error_Code,
			remote: bool,
			reason: Error,
		}{{.Cancel, true, .Peer_Reset}, {.Enhance_Your_Calm, false, .Capacity}, {.Protocol_Error, false, protocol_failed()}}) {
		s := new(H2_Server)
		defer h2_test_server_free(s, context.allocator)
		s._self = s
		reap: [2]http2.Stream_Handle
		s._driver.reap = reap[:]
		st := new(H2_Server_Stream)
		st.server = s
		defer free(st)
		st.handle = {stream_id = 1}
		requests := [1]^H2_Server_Stream{st}
		s._requests = requests[:]
		s._high = len(s._requests)
		by_slot: [1]^H2_Server_Stream
		h2_test_index(s, by_slot[:])
		view := http2.Event_View {
			payload = http2.Reset_Event{stream = st.handle, wire_stream_id = 1, code = sample.code, remote = sample.remote},
		}
		_ = h2_server_event(s, view)
		testing.expectf(t, st.request.closed && st.request.reset, "%v (remote %v): the request did not close", sample.code, sample.remote)
		testing.expectf(t, st.reason == sample.reason, "%v (remote %v): reason %v, want %v", sample.code, sample.remote, st.reason, sample.reason)
	}
}

// A stream's deadline by phase: body_timeout while the body is open and
// unanswered, response_timeout until the handler answered, response_idle_timeout
// from each move after it, and the handler's own deadline (h2_response_deadline)
// in place of the last two, zero meaning none.
@(test)
h2_server_stream_deadline_follows_the_response_phases :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	s._self = s
	s._driver.runtime = &r
	s._config.body_timeout = time.Hour
	s._config.response_timeout = time.Second
	s._config.response_idle_timeout = time.Minute
	st := new(H2_Server_Stream)
	st.server = s
	defer free(st)

	near :: proc(r: ^Runtime, deadline: Deadline, after: time.Duration) -> bool {
		want := deadline_after(r, after)
		return deadline.epoch == want.epoch && abs(want.at - deadline.at) < i64(time.Second / 2)
	}
	testing.expect(t, near(&r, h2_server_stream_deadline(s, st), time.Hour), "the open body: body_timeout")
	st.input.end = true
	testing.expect(t, near(&r, h2_server_stream_deadline(s, st), time.Second), "waiting for the head: response_timeout")
	// The handler answered, its head not sent yet (queued behind the other
	// streams' output): response_idle_timeout, not response_timeout.
	st.answered = true
	testing.expect(t, near(&r, h2_server_stream_deadline(s, st), time.Minute), "answered, the head not sent: response_idle_timeout")
	st.answered = false
	st.head_sent = true
	testing.expect(t, near(&r, h2_server_stream_deadline(s, st), time.Minute), "the head sent: response_idle_timeout")
	st.input.end = false
	testing.expect(t, near(&r, h2_server_stream_deadline(s, st), time.Minute), "answered with the body open: response_idle_timeout")

	fixed := deadline_after(&r, 3 * time.Hour)
	st.deadline_set, st.deadline_fixed = true, fixed
	testing.expect_value(t, h2_server_stream_deadline(s, st), fixed)
	st.head_sent, st.input.end = false, true
	testing.expect_value(t, h2_server_stream_deadline(s, st), fixed)
	st.deadline_fixed = {}
	testing.expect_value(t, h2_server_stream_deadline(s, st), Deadline{})
	st.input.end = false
	testing.expect(t, near(&r, h2_server_stream_deadline(s, st), time.Hour), "the open unanswered body keeps body_timeout")
}

// A zero deadline drains without one, as h1_server_shutdown's and
// server_shutdown's: the open requests are not reset after response_timeout.
@(test)
h2_server_shutdown_without_a_deadline_waits_for_the_requests :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	s._self = s
	s._driver.runtime = &r
	s._config.response_timeout = time.Nanosecond
	h2_server_shutdown(s, {})
	testing.expect(t, h2_server_check_shutdown(s), "the shutdown is seen")
	testing.expect(t, s._draining, "the server drains")
	testing.expect_value(t, s._drain, Deadline{})
	r.started._nsec -= i64(time.Second)
	testing.expect(t, !h2_server_check_shutdown(s), "nothing is reset after response_timeout")
	testing.expect_value(t, h2_server_next_deadline(s), Deadline{})
}

// Two first calls of h2_server_shutdown at once: one call's deadline stands
// whole, never the instant of one with the epoch of the other.
@(test)
h2_server_shutdown_first_deadline_stands_whole :: proc(t: ^testing.T) {
	Race :: struct {
		s:     H2_Server,
		ready: sync.Barrier,
	}
	race := new(Race)
	defer free(race)
	mixed := 0
	for _ in 0 ..< 2000 {
		race.s = {}
		race.s._self = &race.s
		sync.barrier_init(&race.ready, 2)
		other := thread.create_and_start_with_poly_data(race, proc(race: ^Race) {
			sync.barrier_wait(&race.ready)
			h2_server_shutdown(&race.s, {at = 2, epoch = 2})
		})
		sync.barrier_wait(&race.ready)
		h2_server_shutdown(&race.s, {at = 1, epoch = 1})
		thread.join(other)
		thread.destroy(other)
		at := sync.atomic_load(&race.s._shutdown_at)
		epoch := sync.atomic_load(&race.s._shutdown_epoch)
		if !sync.atomic_load(&race.s._shutdown) || u64(at) != epoch {
			mixed += 1
		}
	}
	testing.expect_value(t, mixed, 0)
}

// --- the driver's role options, for the client (plan 022) ---

// A zero idle timeout means the connection never counts as idle.
@(test)
h2_driver_without_idle_timeout_has_no_idle_deadline :: proc(t: ^testing.T) {
	d: H2_Driver
	testing.expect_value(t, h2_driver_idle(&d), Deadline{})
}

// After the peer's end, input already read is fed while that moves; the
// connection is finished once it is fed, stalls or the engine failed.
@(test)
h2_driver_feeds_read_input_before_finishing :: proc(t: ^testing.T) {
	d: H2_Driver
	input: [4]u8
	d.engine_ready, d.peer_gone = true, true
	d.ingress, d.ingress_len, d.fed = input[:], 4, true
	testing.expect(t, !h2_driver_finished(&d), "unfed input that still moves")
	d.fed = false
	testing.expect(t, h2_driver_finished(&d), "unfed input that stalled")
	d.fed, d.ingress_len = true, 0
	testing.expect(t, h2_driver_finished(&d), "all input fed")
	d.ingress_len, d.failed = 4, true
	testing.expect(t, h2_driver_finished(&d), "a failed engine")
}

// The feed that fails the engine keeps the engine's error, so the connection
// reports it (h2_failure_cause) without the Terminal_Event being pumped: a
// PING on stream 1 is the peer's PROTOCOL_ERROR, never a bare Protocol_Failed.
@(test)
h2_driver_feed_keeps_the_engine_error_it_failed_with :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	d := new(H2_Driver)
	defer free(d)
	d.runtime, d.limits = &r, H2_SERVER_DEFAULT_LIMITS
	engine := http2.Config{role = .Server, limits = d.limits, initial_stream_capacity = 8}
	testing.expect_value(t, http2.connection_init(&d.engine, engine, {}, context.allocator), nil)
	defer _ = http2.connection_destroy(&d.engine)
	d.engine_ready = true
	d.refill_at = deadline_after(&r, 0)

	input := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
		"\x00\x00\x00\x04\x00\x00\x00\x00\x00" +
		"\x00\x00\x08\x06\x00\x00\x00\x00\x01" + "\x00\x00\x00\x00\x00\x00\x00\x00"
	ingress: [128]u8
	d.ingress, d.ingress_len = ingress[:], copy(ingress[:], input)

	for _ in 0 ..< 4 {
		if d.failed {
			break
		}

		h2_driver_feed(d)
	}

	testing.expect(t, d.failed, "the PING on a stream failed the engine")
	testing.expect_value(t, d.engine_error, http2.Error(http2.Error_Code.Protocol_Error))
	failure := H2_Failure_Detail{error = d.error, engine = d.engine_error}
	testing.expect_value(t, h2_failure_cause(failure), Error(H2_Error_Code.Protocol_Error))
}

// A resume that ends on a yield holds its output only for the feed's yield
// with input left, which the next resume takes at once, and for at most
// H2_HELD_RESUMES resumes in a row; any other yield writes.
@(test)
h2_driver_output_held_only_for_input_left :: proc(t: ^testing.T) {
	d: H2_Driver
	d.yield = true
	testing.expect(t, !h2_driver_output_held(&d), "a handler's yield")
	d.fed_yield = true
	testing.expect(t, !h2_driver_output_held(&d), "the feed's yield with all its input taken")
	d.ingress_len = 1
	testing.expect(t, h2_driver_output_held(&d), "the feed's yield with input left")
	d.held_resumes = H2_HELD_RESUMES - 1
	testing.expect(t, h2_driver_output_held(&d), "the last resume held")
	d.held_resumes = H2_HELD_RESUMES
	testing.expect(t, !h2_driver_output_held(&d), "held as long as it may be")
}

// A write's worth of output is the queue's own limit when control_frames
// holds fewer frames than half a write's parts: a short queue is full, and
// written, when it can take no more.
@(test)
h2_driver_output_full_at_a_short_queue_limit :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	d := new(H2_Driver)
	defer free(d)
	d.runtime, d.limits = &r, H2_SERVER_DEFAULT_LIMITS
	d.limits.control_frames = 4
	engine := http2.Config{role = .Server, limits = d.limits, initial_stream_capacity = 8}
	testing.expect_value(t, http2.connection_init(&d.engine, engine, {}, context.allocator), nil)
	defer _ = http2.connection_destroy(&d.engine)
	d.engine_ready = true
	d.refill_at = deadline_after(&r, 0)
	testing.expect(t, !h2_driver_output_full(d), "an empty queue")

	PING :: "\x00\x00\x08\x06\x00\x00\x00\x00\x00" + "\x00\x00\x00\x00\x00\x00\x00\x00"
	input := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + "\x00\x00\x00\x04\x00\x00\x00\x00\x00" +
		PING + PING + PING + PING
	ingress: [256]u8
	d.ingress, d.ingress_len = ingress[:], copy(ingress[:], input)

	for _ in 0 ..< 16 {
		h2_driver_feed(d)
	}

	status, _ := http2.connection_output_status(&d.engine)
	testing.expect_value(t, status.limit, 4)
	testing.expect_value(t, status.count, 4)
	testing.expect(t, h2_driver_output_full(d), "a queue at its limit")
	testing.expect(t, !d.failed, "the connection lives")
}

// A refused tunnel head closes the tunnel and hands its stream's events back
// to the role.
@(test)
h2_tunnel_refused_head_returns_events_to_the_role :: proc(t: ^testing.T) {
	state: H2_Tunnel_State
	state.head_pending = true
	h2_tunnel_head_received(&state, 200)
	testing.expect(t, !state.head_pending && !state.closed && !state.refused, "a 2xx opens it")
	state = {head_pending = true}
	h2_tunnel_head_received(&state, 404)
	testing.expect(t, state.closed && state.refused, "a 404 closes and refuses it")
}

// h2_tunnel_wake_at (plan 024): the connection wakes at the earliest deadline
// of its attached steps, steps a tunnel once its deadline passed, and a past
// deadline steps it at the next pass. A detached tunnel's deadline counts for
// nothing.
@(test)
h2_tunnel_wake_at_steps_the_attached_tunnel :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)

	Seen :: struct {
		steps: int,
	}
	step :: proc(t: ^H2_Tunnel, user: rawptr) -> Resume_Result {
		(cast(^Seen)user).steps += 1
		return .Waiting
	}
	d: H2_Driver
	d.runtime = &r
	d.hooks = {
		streams = proc(owner: rawptr) -> bool {return true},
		tunnel = proc(owner: rawptr, state: ^H2_Tunnel_State) {},
	}
	// fin_sent keeps the readiness checks off the (absent) engine.
	a := H2_Tunnel_State {
		driver   = &d,
		fin_sent = true,
	}
	b := a
	tunnels := []^H2_Tunnel_State{&a, &b}
	d.tunnels = tunnels
	d.tunnels_high = len(d.tunnels)
	seen_a, seen_b: Seen
	a.step, a.step_user = step, &seen_a
	b.step, b.step_user = step, &seen_b

	later := deadline_after(&r, time.Hour)
	sooner := deadline_after(&r, time.Minute)
	h2_tunnel_wake_set(&a, later)
	h2_tunnel_wake_set(&b, sooner)
	testing.expect_value(t, h2_driver_next_deadline(&d), sooner)
	testing.expect(t, !h2_driver_tunnels(&d), "nothing is due yet")
	testing.expect_value(t, seen_a.steps + seen_b.steps, 0)

	// A past deadline is due at once and clears.
	h2_tunnel_wake_set(&b, deadline_after(&r, 0))
	testing.expect(t, b.dirty && b.wake_at == {})
	testing.expect(t, h2_driver_tunnels(&d))
	testing.expect_value(t, seen_b.steps, 1)
	testing.expect_value(t, seen_a.steps, 0)
	testing.expect_value(t, h2_driver_next_deadline(&d), later)

	// A deadline that passes while armed steps the tunnel.
	h2_tunnel_wake_set(&a, deadline_after(&r, time.Minute))
	r.started._nsec -= i64(2 * time.Minute)
	testing.expect(t, h2_driver_tunnels(&d))
	testing.expect_value(t, seen_a.steps, 1)
	testing.expect_value(t, a.wake_at, Deadline{})

	// A detached step's deadline is ignored, and zero clears.
	h2_tunnel_wake_set(&a, deadline_after(&r, time.Minute))
	a.step = nil
	testing.expect_value(t, h2_driver_next_deadline(&d), Deadline{})
	b.step = step
	h2_tunnel_wake_set(&b, later)
	h2_tunnel_wake_set(&b, {})
	testing.expect_value(t, h2_driver_next_deadline(&d), Deadline{})
}

// A closing connection whose closed Stream cannot be waited on any more: its
// teardown ends at once (stream_teardown), the Stream counts as settled and
// the close step can finish; the driver never yields in a loop. Before plan
// 036 it slept 10 ms between looks (STREAM_WAIT_RETRY).
@(test)
h2_driver_wait_closing_survives_a_failed_wait :: proc(t: ^testing.T) {
	yields, _, failed := run_on_task(t, proc(p: ^Wait_Probe) {
		stream := new(Stream)
		defer free(stream)
		failing_wait_stream(stream)
		pending := new(Stream_Bridge)
		defer free(pending)
		// Not quiescent: its close never completed.
		stream._bridge = pending
		d := new(H2_Driver)
		defer free(d)
		d.stream, d.runtime = stream, &p.r
		d.closing, d.stream_closed = true, true
		for _ in 0 ..< 8 {
			if h2_driver_wait_closing(d, {}) == .Yield {
				p.yields += 1
			}
		}
		p.flag = d.stream_settled
	})
	testing.expectf(t, yields <= 1, "yielded %d times", yields)
	testing.expect(t, failed, "the Stream counts as settled")
}

// A tunnel the server resets itself (a deadline, the handler abandoning it,
// the connection ending, a cancel) reads .Closed, as a tunnel reset with
// h2_tunnel_reset does. Before, h2_server_close marked every such reset as the
// peer's, and the tunnel read .Cancelled, the kind a peer RST_STREAM gives.
@(test)
h2_server_local_reset_is_not_a_peer_reset :: proc(t: ^testing.T) {
	_, error, peer := run_on_task(t, proc(p: ^Wait_Probe) {
		s := new(H2_Server)
		defer h2_test_server_free(s, context.allocator)
		d := &s._driver
		d.task = &p.task
		state := new(H2_Tunnel_State)
		defer free(state)
		state.driver = d
		state.handle.stream_id = 1
		tunnels := []^H2_Tunnel_State{state}
		d.tunnels = tunnels
		d.tunnels_high = len(d.tunnels)
		st := new(H2_Server_Stream)
		st.server = s
		defer free(st)
		st.tunnel = state
		st.handle = state.handle

		h2_server_close(s, st, true)
		tunnel := H2_Tunnel {
			_driver = d,
			_state  = state,
			_handle = state.handle,
		}
		buffer: [4]u8
		_, p.error = h2_tunnel_read(&tunnel, buffer[:])
		p.flag = state.remote_reset
		d.tunnels = nil
		d.tunnels_high = len(d.tunnels)
	})
	testing.expect_value(t, error, .Handle_Closed)
	testing.expect(t, !peer, "not marked as the peer's reset")
}

// How the facades' send gate shares the send pool among many streams: a
// server engine with H2_SERVER_DEFAULT_LIMITS (64 chunks, 1 MiB), a peer that
// opened every window wide and sent 64 requests, and 64 responses of 8
// chunks each queued round-robin while the socket takes 256 KiB a round.
H2_Pool_Rule :: enum {
	// connection_stream_output_pending: one chunk per stream (a6b7129).
	One,
	// A second chunk whenever one frame is queued (1d4fb27).
	Always_Ahead,
	// h2_output_room: a second chunk only while the pool keeps room for
	// every active stream's first.
	Gate,
}

H2_Pool_Result :: struct {
	refused, rounds, latest_first: int,
	// Refusals although Stream_Output.room said the pool had room.
	room_refused:                  int,
	finished:                      bool,
}

h2_pool_frame :: proc(wire: ^[dynamic]u8, kind, flags: u8, stream: u32, payload: []u8) {
	n := len(payload)
	header := [9]u8{u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream)}
	append(wire, ..header[:])
	append(wire, ..payload)
}

// The peer's side of h2_pool_simulate: what the server wrote, parsed as it
// arrives, and the PING acknowledgements owed (the engine waits for one
// before it retires a stream that closed with grace).
H2_Pool_Peer :: struct {
	out:    [dynamic]u8,
	parsed: int,
	inbox:  [dynamic]u8,
	at:     int,
}

h2_pool_answer :: proc(p: ^H2_Pool_Peer) {
	for p.parsed + 9 <= len(p.out) {
		b := p.out[p.parsed:]
		n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
		if p.parsed + 9 + n > len(p.out) {
			break
		}
		if b[3] == 6 && b[4] & 1 == 0 {
			h2_pool_frame(&p.inbox, 6, 1, 0, b[9:9 + n])
		}
		p.parsed += 9 + n
	}
	// Only the unparsed tail is kept.
	if p.parsed > 1 << 20 {
		remove_range(&p.out, 0, p.parsed)
		p.parsed = 0
	}
}

// Frames the queued output, writes up to budget octets of it, and feeds the
// peer's answers. The events they raise (PING acknowledgements) are released
// as the facade's pump (h2_driver_pump) releases them: an event queue left
// full stops the feed (Backpressure, Events), so the acknowledgements that end
// the closed streams' grace are never read, and the lifecycle commands that
// wait for them hold every stream's DATA (_mandatory_holds). A simulation of
// 100 streams that did not release them stopped with the send pool full (64
// chunks), four PINGs unacknowledged and the event queue full of
// Ping_Ack_Events.
h2_pool_drain :: proc(c: ^http2.Connection, p: ^H2_Pool_Peer, budget: int) {
	defer {
		h2_pool_answer(p)
		for p.at < len(p.inbox) {
			fed := http2.connection_feed(c, p.inbox[p.at:], 1 << 20)
			assert(fed.error == nil)
			p.at += fed.consumed
			released := 0
			for {
				view, ok := http2.connection_poll(c)
				if !ok {
					break
				}
				assert(http2.connection_event_release(c, view.token) == nil)
				released += 1
			}
			if fed.consumed == 0 && released == 0 {
				break
			}
		}
	}
	written := 0
	for _ in 0 ..< 100000 {
		flushed := http2.connection_flush(c, 1 << 20)
		assert(flushed.error == nil)
		_ = http2.connection_lifecycle(c, 1 << 20)
		parts: [16][]u8
		token, count := http2.connection_output_gather(c, parts[:])
		if count == 0 {
			if flushed.status != .Yield {
				return
			}
			continue
		}
		lent := 0
		for part in parts[:count] {
			lent += len(part)
		}
		n := min(lent, budget - written)
		left := n
		for part in parts[:count] {
			k := min(left, len(part))
			append(&p.out, ..part[:k])
			left -= k
		}
		assert(http2.connection_output_advance(c, token, n) == nil)
		written += n
		if written >= budget {
			return
		}
	}
}

h2_pool_simulate :: proc(rule: H2_Pool_Rule, $STREAMS: int) -> (result: H2_Pool_Result) {
	CHUNKS :: 8
	CHUNK :: 16384
	DRAIN :: 256 << 10
	heap := runtime.heap_allocator()
	c: http2.Connection
	// The facade's engine options; every stream's metadata up front, as the
	// facade reserves it on demand.
	options := http2.Engine_Options {
		max_stream_capacity = 2 * STREAMS,
		control_frame_bytes = 256,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
	}
	config := http2.Config {
		role                    = .Server,
		limits                  = H2_SERVER_DEFAULT_LIMITS,
		initial_stream_capacity = 2 * STREAMS,
	}
	assert(http2.connection_init(&c, config, options, heap) == nil)
	defer assert(http2.connection_destroy(&c) == nil)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	peer: H2_Pool_Peer
	peer.out.allocator, peer.inbox.allocator = heap, heap
	defer {
		delete(peer.out)
		delete(peer.inbox)
	}
	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, []u8{0, 4, 0x7f, 0xff, 0xff, 0xff})
	h2_pool_frame(&wire, 8, 0, 0, []u8{0x7f, 0xff, 0, 0})
	block := [6]u8{0x82, 0x87, 0x84, 0x41, 0x01, 'a'}
	for i in 0 ..< STREAMS {
		h2_pool_frame(&wire, 1, 5, u32(1 + 2 * i), block[:])
	}
	handles: [STREAMS]http2.Stream_Handle
	opened := 0
	at := 0
	for _ in 0 ..< 10000 {
		fed := http2.connection_feed(&c, wire[at:], 1 << 20)
		assert(fed.error == nil)
		at += fed.consumed
		for {
			view, ok := http2.connection_poll(&c)
			if !ok {
				break
			}
			if event, is_headers := view.payload.(http2.Headers_Event); is_headers {
				handles[(event.wire_stream_id - 1) / 2] = event.stream
				opened += 1
			}
			assert(http2.connection_event_release(&c, view.token) == nil)
		}
		h2_pool_drain(&c, &peer, 1 << 30)
		if at == len(wire) && opened == STREAMS && fed.status != .Yield {
			break
		}
	}
	assert(opened == STREAMS)
	fields := [1]hpack.Field{{":status", "200", false}}
	for handle in handles {
		for {
			sent := http2.connection_send_headers(&c, handle, fields[:], false)
			if sent == nil {
				break
			}
			assert(sent == http2.HTTP2_Error.Limit_Exceeded)
			h2_pool_drain(&c, &peer, 1 << 30)
		}
	}
	h2_pool_drain(&c, &peer, 1 << 30)
	data: [CHUNK]u8
	left: [STREAMS]int
	first: [STREAMS]int
	reaped: [STREAMS]bool
	for i in 0 ..< STREAMS {
		left[i], first[i] = CHUNKS, -1
	}
	for round in 0 ..< 10000 {
		done := true
		for k in 0 ..< STREAMS {
			i := (k + round) % STREAMS
			if left[i] == 0 {
				continue
			}
			done = false
			output, ok := http2.connection_stream_output(&c, handles[i])
			assert(ok)
			allowed := output.chunks == 0 && !output.end
			switch rule {
			case .One:
				allowed = allowed && output.frames == 0
			case .Always_Ahead:
				allowed = allowed && output.frames <= 1
			case .Gate:
				allowed = h2_output_room(output)
			}
			if !allowed {
				continue
			}
			chunk, made := owned.copy_bounded(data[:], CHUNK, heap)
			assert(made == nil)
			sent := http2.connection_send_data(&c, handles[i], &chunk, left[i] == 1)
			if sent == http2.HTTP2_Error.Limit_Exceeded {
				owned.destroy(&chunk)
				result.refused += 1
				if output.room {
					result.room_refused += 1
				}
				continue
			}
			assert(sent == nil)
			left[i] -= 1
			if first[i] < 0 {
				first[i] = round
			}
		}
		h2_pool_drain(&c, &peer, DRAIN)
		// As the facade does (h2_driver_reap): a stream that ended both ways
		// gives its metadata back.
		for i in 0 ..< STREAMS {
			if left[i] == 0 && !reaped[i] && http2.connection_reap(&c, handles[i]) != .Invalid_State {
				reaped[i] = true
			}
		}
		result.rounds = round + 1
		if done {
			result.finished = true
			break
		}
	}
	for f in first {
		result.latest_first = max(result.latest_first, f)
	}
	h2_pool_drain(&c, &peer, 1 << 30)

	return
}

// 64 streams sending at once under the default limits: with the gate every
// stream gets its first chunk as early as with one chunk per stream, none is
// refused for the pool's limits more often, and all finish in as many
// rounds; queueing a second chunk unconditionally (1d4fb27) takes the room
// later streams need (27 refusals and 35 rounds against 0 and 31 when this
// was written).
@(test)
h2_send_gate_keeps_room_for_every_stream :: proc(t: ^testing.T) {
	one := h2_pool_simulate(.One, 64)
	ahead := h2_pool_simulate(.Always_Ahead, 64)
	gate := h2_pool_simulate(.Gate, 64)
	log.infof("one chunk per stream: %v", one)
	log.infof("always a second chunk: %v", ahead)
	log.infof("the gate: %v", gate)
	testing.expect(t, one.finished && gate.finished)
	testing.expect(t, gate.refused <= one.refused, "the gate is refused more often than one chunk per stream")
	testing.expect(t, gate.latest_first <= one.latest_first, "a stream waited longer for its first chunk")
	testing.expect(t, gate.rounds <= one.rounds, "the gate took more rounds")
	// What the client's and a tunnel's readiness report: room means the
	// chunk is taken.
	for result in ([3]H2_Pool_Result{one, ahead, gate}) {
		testing.expect_value(t, result.room_refused, 0)
	}
}

// 100 streams, the server's default stream limit, against the 64-chunk pool:
// more streams than chunks, so a stream waits for a chunk another stream's
// written frame gives back. Every stream finishes under one chunk per stream
// and under the gate, and the gate takes no more rounds.
@(test)
h2_send_pool_serves_more_streams_than_chunks :: proc(t: ^testing.T) {
	one := h2_pool_simulate(.One, 100)
	gate := h2_pool_simulate(.Gate, 100)
	log.infof("one chunk per stream: %v", one)
	log.infof("the gate: %v", gate)
	testing.expect(t, one.finished, "one chunk per stream did not finish")
	testing.expect(t, gate.finished, "the gate did not finish")
	testing.expect(t, gate.rounds <= one.rounds, "the gate took more rounds")
	testing.expect_value(t, one.room_refused, 0)
	testing.expect_value(t, gate.room_refused, 0)
}

// How many of this connection's response frames are still queued.
h2_output_frames :: proc(c: ^http2.Connection, streams: []^H2_Server_Stream) -> int {
	n := 0
	for st in streams {
		output, ok := http2.connection_stream_output(c, st.handle)
		if ok {
			n += output.frames
		}
	}
	return n
}

// Six streams answer at once through a send pool of two chunks. Each body is
// two frames. A pass that always starts at slot 0 gives stream 0 its second
// frame with the chunk stream 0's first frame returned, and stream 2 is still
// waiting. Resuming at the stream the pool refused gives every stream its
// first frame before any stream gets a second.
@(test)
h2_outputs_give_every_stream_a_first_frame :: proc(t: ^testing.T) {
	STREAMS :: 6
	CHUNK :: 16384
	heap := runtime.heap_allocator()
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)

	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	s._self = s
	s._driver.runtime = &r
	s._driver.allocator = heap
	s._driver.engine_ready = true
	s._driver.role = .Server
	limits := H2_SERVER_DEFAULT_LIMITS
	limits.body_chunks = 2
	limits.streams = STREAMS
	s._driver.limits = limits
	s._config.response_timeout = time.Hour
	s._config.body_min_rate = -1

	options := http2.Engine_Options {
		max_stream_capacity = 2 * STREAMS,
		control_frame_bytes = 256,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
	}
	config := http2.Config {
		role                    = .Server,
		limits                  = limits,
		initial_stream_capacity = 2 * STREAMS,
	}
	assert(http2.connection_init(&s._driver.engine, config, options, heap) == nil)
	defer assert(http2.connection_destroy(&s._driver.engine) == nil)

	wire := make([dynamic]u8, heap)
	defer delete(wire)
	peer: H2_Pool_Peer
	peer.out.allocator, peer.inbox.allocator = heap, heap
	defer {
		delete(peer.out)
		delete(peer.inbox)
	}
	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, []u8{0, 4, 0x7f, 0xff, 0xff, 0xff})
	h2_pool_frame(&wire, 8, 0, 0, []u8{0x7f, 0xff, 0, 0})
	block := [6]u8{0x82, 0x87, 0x84, 0x41, 0x01, 'a'}
	for i in 0 ..< STREAMS {
		h2_pool_frame(&wire, 1, 5, u32(1 + 2 * i), block[:])
	}
	handles: [STREAMS]http2.Stream_Handle
	opened := 0
	at := 0
	for _ in 0 ..< 10000 {
		fed := http2.connection_feed(&s._driver.engine, wire[at:], 1 << 20)
		assert(fed.error == nil)
		at += fed.consumed
		for {
			view, ok := http2.connection_poll(&s._driver.engine)
			if !ok {
				break
			}
			if event, is_headers := view.payload.(http2.Headers_Event); is_headers {
				handles[(event.wire_stream_id - 1) / 2] = event.stream
				opened += 1
			}
			assert(http2.connection_event_release(&s._driver.engine, view.token) == nil)
		}
		h2_pool_drain(&s._driver.engine, &peer, 1 << 30)
		if at == len(wire) && opened == STREAMS && fed.status != .Yield {
			break
		}
	}
	assert(opened == STREAMS)
	fields := [1]hpack.Field{{":status", "200", false}}
	for handle in handles {
		for {
			sent := http2.connection_send_headers(&s._driver.engine, handle, fields[:], false)
			if sent == nil {
				break
			}
			assert(sent == http2.HTTP2_Error.Limit_Exceeded)
			h2_pool_drain(&s._driver.engine, &peer, 1 << 30)
		}
	}
	h2_pool_drain(&s._driver.engine, &peer, 1 << 30)

	body := make([]u8, 2 * CHUNK, heap)
	defer delete(body, heap)
	streams := make([]^H2_Server_Stream, STREAMS, heap)
	exchanges := make([]^Exchange_Body, STREAMS, heap)
	defer {
		for x in exchanges {
			if x != nil {
				exchange_destroy(x)
				free(x, heap)
			}
		}
		delete(exchanges, heap)
		for st in streams {
			if st != nil {
				free(st, heap)
			}
		}
		delete(streams, heap)
	}
	for i in 0 ..< STREAMS {
		x := new(Exchange_Body, heap)
		exchanges[i] = x
		assert(exchange_init(x, .GET, {}, heap) == nil)
		assert(exchange_respond(x, {status = 200, content_length = 2 * CHUNK}) == nil)
		chunk, made := owned.copy_bounded(body, 2 * CHUNK, heap)
		assert(made == nil)
		assert(exchange_submit(x, &chunk) == .Accepted)
		assert(exchange_finish(x) == nil)
		st := new(H2_Server_Stream, heap)
		st.server = s
		st.handle = handles[i]
		st.exchange = x
		st.head_sent = true
		st.input.end = true
		st.request.method = "GET"
		streams[i] = st
	}
	s._requests = streams
	s._high = len(s._requests)
	h2_test_schedule(s)

	first: [STREAMS]int
	for &f in first {
		f = -1
	}
	saw_all := false
	for pass in 0 ..< 40 {
		h2_server_outputs(s)
		for st, i in streams {
			if first[i] < 0 && st.sent > 0 {
				first[i] = pass
			}
		}
		ready := true
		for f in first {
			if f < 0 {
				ready = false
			}
		}
		if ready {
			saw_all = true
			for st, i in streams {
				testing.expectf(t, st.sent <= i64(CHUNK), "stream %d sent %d before every stream had a frame", i, st.sent)
			}
			break
		}
		before := h2_output_frames(&s._driver.engine, streams)
		for _ in 0 ..< 4 {
			h2_pool_drain(&s._driver.engine, &peer, 9 + CHUNK)
			if h2_output_frames(&s._driver.engine, streams) < before {
				break
			}
		}
	}
	testing.expect(t, saw_all, "a stream never received its first frame")
	log.infof("first frame on pass %v", first)
}

// A server with requests open on streams 1, 3 and 5 behind a send pool of one
// chunk, fed through a peer in memory (H2_Pool_Peer) that reads nothing until
// the test drains it. Streams 1 and 3 sent their heads and hold a chunk of
// body each: on the first pass stream 1's DATA frame takes the pool's chunk
// and stream 3 is refused one, and from then every pass ends its scheduling
// at stream 3 (h2_server_outputs), so stream 5, whose request ended, cannot
// have its head queued until the peer reads. response_timeout is a second and
// response_idle_timeout a minute. The runtime's clock moves only when the test
// moves it (h2_queued_advance).
H2_Queued :: struct {
	r:         Runtime,
	s:         ^H2_Server,
	peer:      H2_Pool_Peer,
	wire:      [dynamic]u8,
	fields:    []hpack.Field,
	names:     []u8,
	streams:   [3]^H2_Server_Stream,
	exchanges: [3]^Exchange_Body,
}

h2_queued_init :: proc(q: ^H2_Queued) {
	CHUNK :: 16384
	heap := runtime.heap_allocator()
	assert(init(&q.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	s := new(H2_Server, heap)
	q.s = s
	s._self = s
	s._driver.runtime = &q.r
	s._driver.allocator = heap
	s._driver.engine_ready = true
	s._driver.role = .Server
	limits := H2_SERVER_DEFAULT_LIMITS
	limits.body_chunks = 1
	limits.streams = len(q.streams)
	s._driver.limits = limits
	s._config.allocator = heap
	s._config.body_timeout = time.Hour
	s._config.response_timeout = time.Second
	s._config.response_idle_timeout = time.Minute
	s._config.body_min_rate = -1
	options := http2.Engine_Options {
		max_stream_capacity = 2 * len(q.streams),
		control_frame_bytes = 256,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
	}
	config := http2.Config {
		role                    = .Server,
		limits                  = limits,
		initial_stream_capacity = 2 * len(q.streams),
	}
	assert(http2.connection_init(&s._driver.engine, config, options, heap) == nil)
	q.fields = make([]hpack.Field, 32, heap)
	q.names = make([]u8, 4096, heap)
	s._driver.fields, s._driver.names = q.fields, q.names

	q.wire = make([dynamic]u8, heap)
	q.peer.out.allocator, q.peer.inbox.allocator = heap, heap
	append(&q.wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&q.wire, 4, 0, 0, []u8{0, 4, 0x7f, 0xff, 0xff, 0xff})
	h2_pool_frame(&q.wire, 8, 0, 0, []u8{0x7f, 0xff, 0, 0})
	block := H2_ONE_GET
	for i in 0 ..< len(q.streams) {
		h2_pool_frame(&q.wire, 1, 5, u32(1 + 2 * i), block[:])
	}
	handles: [len(q.streams)]http2.Stream_Handle
	opened := 0
	at := 0
	for _ in 0 ..< 1000 {
		fed := http2.connection_feed(&s._driver.engine, q.wire[at:], 1 << 20)
		assert(fed.error == nil)
		at += fed.consumed
		for {
			view, ok := http2.connection_poll(&s._driver.engine)
			if !ok {
				break
			}
			if event, is_headers := view.payload.(http2.Headers_Event); is_headers {
				handles[(event.wire_stream_id - 1) / 2] = event.stream
				opened += 1
			}
			assert(http2.connection_event_release(&s._driver.engine, view.token) == nil)
		}
		h2_pool_drain(&s._driver.engine, &q.peer, 1 << 30)
		if at == len(q.wire) && opened == len(q.streams) && fed.status != .Yield {
			break
		}
	}
	assert(opened == len(q.streams))

	body := make([]u8, CHUNK, heap)
	defer delete(body, heap)
	status := [1]hpack.Field{{":status", "200", false}}
	for i in 0 ..< len(q.streams) {
		x := new(Exchange_Body, heap)
		assert(exchange_init(x, .GET, {}, heap) == nil)
		st := new(H2_Server_Stream, heap)
		st.server = s
		st.handle = handles[i]
		st.input.end = true
		st.request.method = "GET"
		q.streams[i], q.exchanges[i] = st, x
		if i == len(q.streams) - 1 {
			// The request ended and its handler has not answered:
			// response_timeout runs for it. The test answers with x.
			st.deadline = h2_server_stream_deadline(s, st)
			continue
		}
		st.exchange = x
		assert(exchange_respond(x, {status = 200, content_length = -1}) == nil)
		chunk, made := owned.copy_bounded(body, CHUNK, heap)
		assert(made == nil)
		assert(exchange_submit(x, &chunk) == .Accepted)
		assert(http2.connection_send_headers(&s._driver.engine, st.handle, status[:], false) == nil)
		st.head_sent = true
	}
	h2_pool_drain(&s._driver.engine, &q.peer, 1 << 30)
	clear(&q.peer.out)
	q.peer.parsed = 0
	s._requests = make([]^H2_Server_Stream, len(q.streams), heap)
	copy(s._requests, q.streams[:])
	s._high = len(s._requests)
	h2_test_schedule(s)
}

h2_queued_destroy :: proc(q: ^H2_Queued) {
	heap := runtime.heap_allocator()
	for x in q.exchanges {
		exchange_destroy(x)
		free(x, heap)
	}
	for st in q.streams {
		free(st, heap)
	}
	delete(q.s._requests, heap)
	assert(http2.connection_destroy(&q.s._driver.engine) == nil)
	h2_test_server_free(q.s, heap)
	delete(q.fields, heap)
	delete(q.names, heap)
	delete(q.wire)
	delete(q.peer.out)
	delete(q.peer.inbox)
	assert(destroy(&q.r) == nil)
}

// Moves the runtime's clock d on.
h2_queued_advance :: proc(q: ^H2_Queued, d: time.Duration) {
	q.r.started._nsec -= i64(d)
}

// response_timeout is the wait for the handler's answer, not for the server
// to queue its head (3e8a1db1). With the send pool full (stream 1 holds its
// one chunk, stream 3 waits for it) and the peer reading nothing, a stream
// whose handler answers has its head queued at once: a head takes no pool
// chunk, so it never waits behind the pool's waiters. From then on
// response_idle_timeout bounds it, so it is not reset past response_timeout.
// A handler that never answers is still reset after response_timeout. The
// test moves the runtime's clock.
@(test)
h2_server_response_timeout_ends_when_the_handler_answers :: proc(t: ^testing.T) {
	for answers in ([]bool{true, false}) {
		q: H2_Queued
		h2_queued_init(&q)
		defer h2_queued_destroy(&q)
		s := q.s
		waiting := q.streams[2]

		for _ in 0 ..< 4 {
			h2_server_outputs(s)
		}
		testing.expectf(t, q.streams[0].sent > 0 && q.streams[1].sent == 0, "answers %v: stream 1 holds the pool's chunk and stream 3 waits for it", answers)
		testing.expect(t, s._pool_head == q.streams[1], "the refused stream leads the pool waiters")

		if answers {
			assert(exchange_respond(q.exchanges[2], {status = 204, content_length = 0}) == nil)
			assert(exchange_finish(q.exchanges[2]) == nil)
			h2_server_answer(s, waiting, q.exchanges[2])
		}
		h2_server_outputs(s)
		testing.expectf(t, waiting.head_sent == answers && !waiting.request.closed, "answers %v: head sent %v", answers, waiting.head_sent)
		testing.expectf(t, q.streams[1].sent == 0 && q.streams[1].pool_wait, "answers %v: stream 3 no longer waits for the pool", answers)

		// Past response_timeout, short of response_idle_timeout. Two passes:
		// an expired deadline is judged once more on the next pass.
		h2_queued_advance(&q, 2 * time.Second)
		for _ in 0 ..< 4 {
			h2_server_outputs(s)
		}
		if !answers {
			testing.expectf(t, waiting.request.closed && waiting.request.reset, "the unanswered stream was not reset after response_timeout")
			testing.expect_value(t, waiting.reason, Error(.Deadline_Exceeded))
			continue
		}
		testing.expectf(t, waiting.reason == nil, "the answered stream was reset (%v) past response_timeout", waiting.reason)
		h2_pool_drain(&s._driver.engine, &q.peer, 1 << 30)

		heap := runtime.heap_allocator()
		frames := h2_wire_frames(q.peer.out[:], heap)
		defer delete(frames, heap)
		heads, resets := 0, 0
		for frame in frames {
			if frame.stream == 5 && frame.kind == 1 {
				heads += 1
			}
			if frame.stream == 5 && frame.kind == 3 {
				resets += 1
			}
		}
		testing.expect_value(t, heads, 1)
		testing.expect_value(t, resets, 0)
	}
}

// h2_server_stats is safe from another thread up to h2_server_destroy, which
// waits for a read in progress before it zeroes the counters. bytes_sent is
// what the driver counted (h2_driver_write).
@(test)
h2_server_stats_from_another_thread :: proc(t: ^testing.T) {
	Probe :: struct {
		s:         H2_Server,
		destroyed: bool,
	}
	p := new(Probe)
	defer free(p)
	p.s._self = &p.s
	p.s._stats = {resumes = 7, streams_total = 2}
	p.s._driver.bytes_sent = 4096
	testing.expect_value(t, h2_server_stats(&p.s), H2_Server_Stats{resumes = 7, streams_total = 2, bytes_sent = 4096})

	testing.expect(t, any_thread_enter(&p.s._gate))
	destroyer := thread.create_and_start_with_poly_data(p, proc(p: ^Probe) {
		h2_server_destroy(&p.s)
		sync.atomic_store(&p.destroyed, true)
	})
	for start := time.tick_now(); !sync.atomic_load(&p.s._gate.closed) && time.tick_since(start) < 2 * time.Second; {
	}
	testing.expect(t, sync.atomic_load(&p.s._gate.closed), "destroy did not reach the gate")
	// The destroy is in the gate: one that did not wait would finish now. While
	// the reader holds the gate the record is intact.
	time.sleep(GATE_OBSERVATION)
	testing.expect(t, !sync.atomic_load(&p.destroyed), "the destroy waited for the read in progress")
	testing.expect_value(t, p.s._stats.resumes, u64(7))
	any_thread_leave(&p.s._gate)
	thread.join(destroyer)
	thread.destroy(destroyer)
	testing.expect(t, sync.atomic_load(&p.destroyed))
	testing.expect_value(t, h2_server_stats(&p.s), H2_Server_Stats{})
}

// A response's trailers that the request's budget refuses to copy are
// .Capacity, and h2_server_failure's budget names the scope's reason
// (docs/errors.md row 8) while the connection goes on.
@(test)
h2_respond_trailers_names_a_budget_refusal :: proc(t: ^testing.T) {
	_, error, flag := run_on_task(t, proc(p: ^Wait_Probe) {
		scope, created := budget.create_root({bytes = 16, streams = 1, jobs = 1})
		assert(created == .None)
		defer budget.release_scope(&scope)
		binding, bound := budget.create(scope)
		assert(bound == nil)
		defer budget.binding_release(&binding)

		s: H2_Server
		s._self = &s
		s._driver.task = &p.task
		st := new(H2_Server_Stream)
		st.server = &s
		defer free(st)
		st.handle = {stream_id = 1}
		st.request.allocator = budget.allocator(binding)
		requests := [1]^H2_Server_Stream{st}
		s._requests = requests[:]
		s._high = len(s._requests)
		by_slot: [1]^H2_Server_Stream
		h2_test_index(&s, by_slot[:])

		trailers := []http.Header{{"x-checksum", "a value longer than the sixteen bytes the scope allows"}}
		p.error = h2_respond_trailers(&s, {_handle = st.handle}, trailers)
		p.flag = h2_server_failure(&s) == Budget_Scope_Error.Limit_Exceeded
	})
	testing.expect_value(t, error, .Capacity)
	testing.expect(t, flag, "h2_server_failure names the budget's refusal")
}

// A request's summary as the engine hands it over: validated, which counts
// what the copy needs.
h2_server_test_summary :: proc(t: ^testing.T, fields: []hpack.Field) -> http2.Header_Summary {
	summary, error := http2.headers_validate(fields, .Request)
	testing.expect_value(t, error, nil)
	return summary
}

// An empty cookie crumb is no cookie-pair (RFC 6265 section 4.2.1): the join
// skips it instead of leaving "a=1; " with a trailing separator, and a request
// whose cookie fields are all empty reaches the handler with none, as Envoy
// does. HTTP/3 shares the join (h3_record_open).
@(test)
h2_server_copy_request_skips_empty_cookie_crumbs :: proc(t: ^testing.T) {
	fields := []hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "a.example", false},
		{":path", "/", false},
		{"cookie", "", true},
		{"cookie", "a=1", true},
		{"accept", "*/*", false},
		{"cookie", "", true},
		{"cookie", "b=2", true},
	}
	count, joined := request_cookies_size(fields)
	testing.expect_value(t, count, 2)
	testing.expect_value(t, joined, len("a=1; b=2"))
	st: H2_Server_Stream
	st.request.allocator = context.allocator
	testing.expect(t, h2_server_copy_request(&st, h2_server_test_summary(t, fields)), "copied")
	defer {
		delete(st.storage)
		delete(st.request.headers)
	}
	want := []http.Header{{"cookie", "a=1; b=2"}, {"accept", "*/*"}}
	testing.expect_value(t, len(st.request.headers), len(want))
	for header, i in st.request.headers {
		if i < len(want) {
			testing.expect_value(t, header, want[i])
		}
	}

	// Only empty crumbs: no cookie field at all.
	empty := []hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "a.example", false},
		{":path", "/", false},
		{"cookie", "", true},
		{"accept", "*/*", false},
		{"cookie", "", true},
	}
	none: H2_Server_Stream
	none.request.allocator = context.allocator
	testing.expect(t, h2_server_copy_request(&none, h2_server_test_summary(t, empty)), "copied")
	defer {
		delete(none.storage)
		delete(none.request.headers)
	}
	testing.expect_value(t, len(none.request.headers), 1)
	if len(none.request.headers) == 1 {
		testing.expect_value(t, none.request.headers[0], http.Header{"accept", "*/*"})
	}
}

// A client may split its cookie field into one field per crumb (RFC 9113
// section 8.2.3): the request's copy joins them with "; ", in field order and
// at the place of the first, and leaves the other fields as they came.
@(test)
h2_server_copy_request_joins_cookie_fields :: proc(t: ^testing.T) {
	fields := []hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "a.example", false},
		{":path", "/", false},
		{"accept", "*/*", false},
		{"cookie", "a=1", true},
		{"x-trace", "7", false},
		{"cookie", "b=2", true},
		{"cookie", "c=3", true},
	}
	st: H2_Server_Stream
	st.request.allocator = context.allocator
	testing.expect(t, h2_server_copy_request(&st, h2_server_test_summary(t, fields)), "copied")
	defer {
		delete(st.storage)
		delete(st.request.headers)
	}
	want := []http.Header{{"accept", "*/*"}, {"cookie", "a=1; b=2; c=3"}, {"x-trace", "7"}}
	testing.expect_value(t, len(st.request.headers), len(want))
	for header, i in st.request.headers {
		if i < len(want) {
			testing.expect_value(t, header, want[i])
		}
	}
	testing.expect_value(
		t,
		len(st.storage),
		len("GEThttpsa.example/") + len("accept*/*cookiea=1; b=2; c=3x-trace7"),
	)

	// One cookie field stays as it is.
	single: H2_Server_Stream
	single.request.allocator = context.allocator
	testing.expect(t, h2_server_copy_request(&single, h2_server_test_summary(t, fields[:6])), "copied")
	defer {
		delete(single.storage)
		delete(single.request.headers)
	}
	testing.expect_value(t, len(single.request.headers), 2)
	if len(single.request.headers) == 2 {
		testing.expect_value(t, single.request.headers[1], http.Header{"cookie", "a=1"})
	}
}

// Header_Summary is public: a summary a host builds itself has no counts
// from validation, so the copy counts its fields; one whose counts do not
// match its fields is refused, never written past.
@(test)
h2_server_copy_request_counts_a_built_summary :: proc(t: ^testing.T) {
	fields := []hpack.Field {
		{":method", "GET", false},
		{"accept", "*/*", false},
		{"cookie", "a=1", true},
		{"x-trace", "7", false},
		{"cookie", "b=2", true},
	}
	built := http2.Header_Summary{fields = fields, method = "GET", path = "/"}
	st: H2_Server_Stream
	st.request.allocator = context.allocator
	testing.expect(t, h2_server_copy_request(&st, built), "copied")
	defer {
		delete(st.storage)
		delete(st.request.headers)
	}
	want := []http.Header{{"accept", "*/*"}, {"cookie", "a=1; b=2"}, {"x-trace", "7"}}
	testing.expect_value(t, len(st.request.headers), len(want))
	for header, i in st.request.headers {
		if i < len(want) {
			testing.expect_value(t, header, want[i])
		}
	}

	Forged :: struct {
		regular_fields, regular_bytes, cookies, cookie_bytes: u32,
	}
	// Too few fields, too few octets, a cookie too short, too many fields.
	forgeries := []Forged{{1, 9, 1, 8}, {2, 4, 1, 8}, {2, 17, 1, 3}, {3, 17, 1, 8}}
	for forgery, n in forgeries {
		forged := built
		forged.counted = true
		forged.regular_fields, forged.regular_bytes = forgery.regular_fields, forgery.regular_bytes
		forged.cookies, forged.cookie_bytes = forgery.cookies, forgery.cookie_bytes
		refused: H2_Server_Stream
		refused.request.allocator = context.allocator
		testing.expectf(t, !h2_server_copy_request(&refused, forged), "forgery %d copied", n)
		testing.expectf(t, refused.storage == nil && refused.request.headers == nil, "forgery %d", n)
	}

	// The true counts, marked counted, copy as validation's would.
	honest := built
	honest.counted = true
	honest.regular_fields, honest.regular_bytes, honest.cookies, honest.cookie_bytes = 2, 17, 1, 8
	same: H2_Server_Stream
	same.request.allocator = context.allocator
	testing.expect(t, h2_server_copy_request(&same, honest), "copied")
	defer {
		delete(same.storage)
		delete(same.request.headers)
	}
	testing.expect_value(t, len(same.request.headers), len(want))
}

// A request may carry Host instead of :authority (RFC 9113 section 8.3.1);
// the engine accepts it, and the copy takes the authority from it so that
// request_authority gives the Host as HTTP/1.1 does. With :authority present
// (the engine has checked that a Host equals it) :authority stays, and the
// Host field is kept among the headers either way. The :path is kept as it
// came, never normalised (RFC 9113 section 8.3.1).
@(test)
h2_server_copy_request_takes_the_authority_from_host :: proc(t: ^testing.T) {
	fields := []hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "//foo/../bar", false},
		{"host", "example.org:8443", false},
	}
	st: H2_Server_Stream
	st.request.allocator = context.allocator
	testing.expect(t, h2_server_copy_request(&st, h2_server_test_summary(t, fields)), "copied")
	defer {
		delete(st.storage)
		delete(st.request.headers)
	}
	testing.expect_value(t, st.request.authority, "example.org:8443")
	testing.expect_value(t, st.request.path, "//foo/../bar")
	testing.expect_value(t, len(st.request.headers), 1)
	if len(st.request.headers) == 1 {
		testing.expect_value(t, st.request.headers[0], http.Header{"host", "example.org:8443"})
	}

	with_authority := []hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org:8443", false},
		{":path", "//foo/../bar", false},
		{"host", "example.org:8443", false},
	}
	both: H2_Server_Stream
	both.request.allocator = context.allocator
	testing.expect(t, h2_server_copy_request(&both, h2_server_test_summary(t, with_authority)), "copied")
	defer {
		delete(both.storage)
		delete(both.request.headers)
	}
	testing.expect_value(t, both.request.authority, "example.org:8443")

	// A scheme that is not http or https may come with no authority.
	other := []hpack.Field{{":method", "GET", false}, {":scheme", "x-other", false}, {":path", "/", false}}
	none: H2_Server_Stream
	none.request.allocator = context.allocator
	testing.expect(t, h2_server_copy_request(&none, h2_server_test_summary(t, other)), "copied")
	defer {
		delete(none.storage)
		delete(none.request.headers)
	}
	testing.expect_value(t, none.request.authority, "")
}

// expect: 100-continue asks for a 100 (Continue), its value compared without
// case (RFC 9110 section 10.1.1); any other expectation, or none, does not.
@(test)
h2_expects_continue_matches_the_one_expectation :: proc(t: ^testing.T) {
	testing.expect(t, h2_expects_continue({{"accept", "*/*"}, {"expect", "100-continue"}}))
	testing.expect(t, h2_expects_continue({{"expect", "100-CONTINUE"}}))
	testing.expect(t, !h2_expects_continue({{"expect", "100-continue, x"}}))
	testing.expect(t, !h2_expects_continue({{"x-expect", "100-continue"}}))
	testing.expect(t, !h2_expects_continue(nil))
}

// A padded field value is malformed over HTTP/2 (RFC 9113 section 8.2.1), and
// the SP and HTAB at either end are not part of it (RFC 9110 section 5.5): the
// response, trailer and tunnel fields go out without them, as subslices of the
// handler's values. Other control bytes are left for the engine to refuse.
@(test)
h2_response_fields_trim_padded_values :: proc(t: ^testing.T) {
	fields: [8]hpack.Field
	names: [128]u8
	headers := []http.Header{{"X-A", " a"}, {"X-B", "b\t"}, {"X-C", " \tc d\t "}, {"X-E", " "}}
	built, ok := h2_response_fields(fields[:], names[:], 200, headers, 3, true)
	testing.expect(t, ok)
	testing.expect_value(t, len(built), 6)
	if len(built) != 6 {
		return
	}
	for want, i in ([]string{"a", "b", "c d", ""}) {
		testing.expectf(t, built[i + 1].value == want, "%s sent as %q", built[i + 1].name, built[i + 1].value)
	}
	at := uintptr(raw_data(built[3].value))
	testing.expect(t, at == uintptr(raw_data(headers[2].value)) + 2, "the value is a subslice of the handler's")
	// The section passes the engine's own field check.
	_, invalid := http2.headers_validate(built, .Response)
	testing.expect_value(t, invalid, nil)

	// Trailers (status 0) are trimmed the same way.
	trailers, trailed := h2_response_fields(fields[:], names[:], 0, []http.Header{{"X-Sum", "\tabc "}}, -1, false)
	testing.expect(t, trailed && len(trailers) == 1 && trailers[0].value == "abc")
}

// The frames the engine wrote to the peer, as (kind, flags, stream, length).
H2_Wire_Frame :: struct {
	kind, flags: u8,
	stream:      u32,
	length:      int,
}

h2_wire_frames :: proc(out: []u8, allocator := context.allocator) -> []H2_Wire_Frame {
	frames := make([dynamic]H2_Wire_Frame, allocator)
	at := 0
	for at + 9 <= len(out) {
		length := int(out[at]) << 16 | int(out[at + 1]) << 8 | int(out[at + 2])
		stream := (u32(out[at + 5]) & 0x7f) << 24 | u32(out[at + 6]) << 16 | u32(out[at + 7]) << 8 | u32(out[at + 8])
		append(&frames, H2_Wire_Frame{out[at + 3], out[at + 4], stream, length})
		at += 9 + length
	}
	return frames[:]
}

// RFC 9113 section 8.1.1: a response to HEAD has no content. H2_Request's doc
// asks the handler to initialise its exchange with .HEAD, but a handler
// shared with HTTP/1.1 (whose server drops the body from request.method)
// may answer a HEAD with a .GET exchange and a body. The server frames no
// DATA with octets for it: the head goes out with the body's content-length,
// the chunks are released unsent, and an empty DATA with END_STREAM ends the
// stream.
@(test)
h2_server_sends_no_data_on_a_head_response :: proc(t: ^testing.T) {
	heap := runtime.heap_allocator()
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)

	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	s._self = s
	s._driver.runtime = &r
	s._driver.allocator = heap
	s._driver.engine_ready = true
	s._driver.role = .Server
	limits := H2_SERVER_DEFAULT_LIMITS
	limits.streams = 1
	s._driver.limits = limits
	s._config.response_timeout, s._config.response_idle_timeout = time.Hour, time.Hour
	s._config.body_min_rate = -1
	options := http2.Engine_Options {
		max_stream_capacity = 2,
		control_frame_bytes = 256,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
	}
	config := http2.Config {
		role                    = .Server,
		limits                  = limits,
		initial_stream_capacity = 2,
	}
	assert(http2.connection_init(&s._driver.engine, config, options, heap) == nil)
	defer assert(http2.connection_destroy(&s._driver.engine) == nil)
	fields := make([]hpack.Field, 32, heap)
	names := make([]u8, 4096, heap)
	defer delete(fields, heap)
	defer delete(names, heap)
	s._driver.fields, s._driver.names = fields, names

	wire := make([dynamic]u8, heap)
	defer delete(wire)
	peer: H2_Pool_Peer
	peer.out.allocator, peer.inbox.allocator = heap, heap
	defer {
		delete(peer.out)
		delete(peer.inbox)
	}
	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, nil)
	// :method HEAD (a literal, name index 2), :scheme https, :path /,
	// :authority a; END_HEADERS and END_STREAM.
	block := [11]u8{0x02, 4, 'H', 'E', 'A', 'D', 0x87, 0x84, 0x41, 0x01, 'a'}
	h2_pool_frame(&wire, 1, 5, 1, block[:])
	handle: http2.Stream_Handle
	opened := false
	at := 0
	for _ in 0 ..< 1000 {
		fed := http2.connection_feed(&s._driver.engine, wire[at:], 1 << 20)
		assert(fed.error == nil)
		at += fed.consumed
		for {
			view, ok := http2.connection_poll(&s._driver.engine)
			if !ok {
				break
			}
			if event, is_headers := view.payload.(http2.Headers_Event); is_headers {
				handle, opened = event.stream, true
			}
			assert(http2.connection_event_release(&s._driver.engine, view.token) == nil)
		}
		h2_pool_drain(&s._driver.engine, &peer, 1 << 30)
		if at == len(wire) && opened && fed.status != .Yield {
			break
		}
	}
	assert(opened)
	clear(&peer.out)
	peer.parsed = 0

	x := new(Exchange_Body, heap)
	defer {
		exchange_destroy(x)
		free(x, heap)
	}
	assert(exchange_init(x, .GET, {}, heap) == nil)
	assert(exchange_respond(x, {status = 200, content_length = 2}) == nil)
	chunk, made := owned.copy_bounded(transmute([]u8)string("ok"), 2, heap)
	assert(made == nil)
	assert(exchange_submit(x, &chunk) == .Accepted)
	assert(exchange_finish(x) == nil)
	st := new(H2_Server_Stream, heap)
	st.server = s
	defer free(st, heap)
	st.handle = handle
	st.exchange = x
	st.input.end = true
	st.request.method = "HEAD"
	streams := []^H2_Server_Stream{st}
	s._requests = streams
	s._high = len(s._requests)
	h2_test_schedule(s)

	for _ in 0 ..< 40 {
		h2_server_outputs(s)
		h2_pool_drain(&s._driver.engine, &peer, 1 << 30)
		if st.final_sent {
			break
		}
	}
	frames := h2_wire_frames(peer.out[:], heap)
	defer delete(frames, heap)
	testing.expectf(t, st.final_sent, "the response did not end: head_sent %v offset %d state %v frames %v", st.head_sent, st.offset, x.state, frames)
	heads, data_with_octets, empty_ends := 0, 0, 0
	for frame in frames {
		if frame.stream != 1 {
			continue
		}
		switch frame.kind {
		case 1:
			heads += 1
		case 0:
			if frame.length > 0 {
				data_with_octets += 1
			} else if frame.flags & 1 != 0 {
				empty_ends += 1
			}
		}
	}
	testing.expect_value(t, heads, 1)
	testing.expectf(t, data_with_octets == 0, "%d DATA frames with octets on a HEAD response: %v", data_with_octets, frames)
	testing.expect_value(t, empty_ends, 1)
}

// A handler that cancels its exchange, or whose exchange failed, ends the
// stream with a reset that reads .Host_Cancelled, as on HTTP/1.1
// (request_failure).
@(test)
h2_server_reads_host_cancelled_for_an_exchange_the_handler_ended :: proc(t: ^testing.T) {
	h2_host_cancelled_case(t, false)
	h2_host_cancelled_case(t, true)
}

// failed: the exchange failed; otherwise the handler cancelled it.
h2_host_cancelled_case :: proc(t: ^testing.T, failed: bool) {
	heap := runtime.heap_allocator()
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)

	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	s._self = s
	s._driver.runtime = &r
	s._driver.allocator = heap
	s._driver.engine_ready = true
	s._driver.role = .Server
	limits := H2_SERVER_DEFAULT_LIMITS
	limits.streams = 1
	s._driver.limits = limits
	s._config.response_timeout, s._config.response_idle_timeout = time.Hour, time.Hour
	s._config.body_min_rate = -1
	options := http2.Engine_Options {
		max_stream_capacity = 2,
		control_frame_bytes = 256,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
	}
	config := http2.Config {
		role                    = .Server,
		limits                  = limits,
		initial_stream_capacity = 2,
	}
	assert(http2.connection_init(&s._driver.engine, config, options, heap) == nil)
	defer assert(http2.connection_destroy(&s._driver.engine) == nil)
	fields := make([]hpack.Field, 32, heap)
	names := make([]u8, 4096, heap)
	defer delete(fields, heap)
	defer delete(names, heap)
	s._driver.fields, s._driver.names = fields, names

	wire := make([dynamic]u8, heap)
	defer delete(wire)
	peer: H2_Pool_Peer
	peer.out.allocator, peer.inbox.allocator = heap, heap
	defer {
		delete(peer.out)
		delete(peer.inbox)
	}
	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, nil)
	// :method GET (index 2), :scheme https, :path /, :authority a;
	// END_HEADERS and END_STREAM.
	block := [6]u8{0x82, 0x87, 0x84, 0x41, 0x01, 'a'}
	h2_pool_frame(&wire, 1, 5, 1, block[:])
	handle: http2.Stream_Handle
	opened := false
	at := 0
	for _ in 0 ..< 1000 {
		fed := http2.connection_feed(&s._driver.engine, wire[at:], 1 << 20)
		assert(fed.error == nil)
		at += fed.consumed
		for {
			view, ok := http2.connection_poll(&s._driver.engine)
			if !ok {
				break
			}
			if event, is_headers := view.payload.(http2.Headers_Event); is_headers {
				handle, opened = event.stream, true
			}
			assert(http2.connection_event_release(&s._driver.engine, view.token) == nil)
		}
		h2_pool_drain(&s._driver.engine, &peer, 1 << 30)
		if at == len(wire) && opened && fed.status != .Yield {
			break
		}
	}
	assert(opened)
	clear(&peer.out)
	peer.parsed = 0

	{
		x := new(Exchange_Body, heap)
		defer {
			exchange_destroy(x)
			free(x, heap)
		}
		assert(exchange_init(x, .GET, {}, heap) == nil)
		assert(exchange_respond(x, {status = 200, content_length = 2}) == nil)
		if failed {
			assert(exchange_fail(x, .Wrong_Phase))
		} else {
			assert(exchange_cancel(x))
		}
		st := new(H2_Server_Stream, heap)
		st.server = s
		defer free(st, heap)
		st.handle = handle
		st.exchange = x
		st.input.end = true
		st.request.method = "GET"
		s._requests = []^H2_Server_Stream{st}
		s._high = len(s._requests)
		h2_test_schedule(s)
		h2_server_outputs(s)
		testing.expectf(t, st.request.closed && st.request.reset, "failed %v: the stream was reset", failed)
		want: Error = .Host_Cancelled
		testing.expect_value(t, h2_server_closed(st), want)
	}
}

// A plain CONNECT (no :protocol) asks for a TCP tunnel, which no handler can
// open (h2_tunnel_accept takes an extended CONNECT only): the server answers
// 501 itself, as HTTP/1.1 and HTTP/3 do, and the handler never sees it. An
// extended CONNECT is admitted for the handler as before.
@(test)
h2_server_open_answers_a_plain_connect_501 :: proc(t: ^testing.T) {
	heap := runtime.heap_allocator()
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	for protocol in ([]string{"", "websocket"}) {
		s := new(H2_Server, heap)
		defer h2_test_server_free(s, heap)
		s._self = s
		s._driver.runtime = &r
		s._driver.allocator = heap
		s._config.allocator = heap
		s._config.body_timeout, s._config.response_timeout = time.Hour, time.Hour
		s._config.max_request_body_bytes = 1 << 20
		slots := [1]^H2_Server_Stream{}
		s._requests = slots[:]
		s._high = len(s._requests)
		s._requests_max = 2
		h2_test_reserve(s)
		fields := []hpack.Field{{":method", "CONNECT", false}, {":authority", "example.com:443", false}}
		event := http2.Headers_Event {
			stream  = {stream_id = 1},
			kind    = .Request,
			summary = {fields = fields, method = "CONNECT", authority = "example.com:443", protocol = protocol, path = "/chat" if protocol != "" else ""},
		}
		testing.expect(t, h2_server_open(s, event), "the request was not admitted")
		st := s._requests[0]
		if st == nil {
			continue
		}
		defer h2_server_free_stream(s, st)
		if protocol == "" {
			testing.expect_value(t, st.answer, 501)
			testing.expect(t, st.oversized && st.unhandled, "a plain CONNECT reaches the handler")
		} else {
			testing.expect_value(t, st.answer, 0)
			testing.expect(t, !st.unhandled, "an extended CONNECT was refused")
			testing.expect_value(t, st.request.protocol, "websocket")
		}
	}
}

// Request trailers past the header limits, dropped by the engine, are
// answered as an oversized head is while no response head left: 431 in
// place of the handler's answer, its reads failing with .Capacity.
@(test)
h2_server_answers_oversized_trailers_431_before_the_head :: proc(t: ^testing.T) {
	heap := runtime.heap_allocator()
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	s := new(H2_Server, heap)
	defer h2_test_server_free(s, heap)
	s._self = s
	s._driver.runtime = &r
	s._driver.allocator = heap
	s._config.allocator = heap
	s._config.body_timeout, s._config.response_timeout = time.Hour, time.Hour
	s._config.max_request_body_bytes = 1 << 20
	slots := [1]^H2_Server_Stream{}
	s._requests = slots[:]
	s._high = len(s._requests)
	s._requests_max = 2
	h2_test_reserve(s)
	fields := []hpack.Field{{":method", "POST", false}, {":path", "/", false}}
	event := http2.Headers_Event {
		stream  = {stream_id = 1},
		kind    = .Request,
		summary = {fields = fields, method = "POST", path = "/"},
	}
	testing.expect(t, h2_server_open(s, event), "the request was not admitted")
	st := s._requests[0]
	if st == nil {
		return
	}
	defer h2_server_free_stream(s, st)
	h2_server_trailers_oversized(s, st)
	testing.expect_value(t, st.answer, 431)
	testing.expect(t, st.oversized && st.input.end && !st.request.closed, "not answered by the server")
	testing.expect_value(t, st.reason, Error(.Capacity))
}

// An oversized head (past the header list limits) is dropped by the engine
// and the request copied empty for the 431: its declared content-length goes
// with the fields, so nothing of the dropped head reaches the stream's
// record. A head within the limits keeps its length.
@(test)
h2_server_open_drops_the_length_of_an_oversized_head :: proc(t: ^testing.T) {
	heap := runtime.heap_allocator()
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	for oversized in ([]bool{true, false}) {
		s := new(H2_Server, heap)
		defer h2_test_server_free(s, heap)
		s._self = s
		s._driver.runtime = &r
		s._driver.allocator = heap
		s._config.allocator = heap
		s._config.body_timeout, s._config.response_timeout = time.Hour, time.Hour
		s._config.max_request_body_bytes = 1 << 20
		slots := [1]^H2_Server_Stream{}
		s._requests = slots[:]
		s._high = len(s._requests)
		s._requests_max = 2
		h2_test_reserve(s)
		fields := []hpack.Field{{":method", "POST", false}, {":path", "/", false}}
		event := http2.Headers_Event {
			stream    = {stream_id = 1},
			kind      = .Request,
			summary   = {fields = fields, method = "POST", path = "/", content_length = 5},
			oversized = oversized,
		}
		testing.expect(t, h2_server_open(s, event), "the request was not admitted")
		st := s._requests[0]
		if st == nil {
			continue
		}
		defer h2_server_free_stream(s, st)
		if oversized {
			testing.expect_value(t, st.request.content_length, i64(-1))
			testing.expect_value(t, st.answer, 431)
			testing.expect(t, st.oversized && st.unhandled, "answered by the server itself")
		} else {
			testing.expect_value(t, st.request.content_length, i64(5))
			testing.expect(t, !st.oversized, "a head within the limits")
		}
	}
}

// A server over an engine with one request open on stream 1, fed through a
// peer in memory (H2_Pool_Peer), for tests that drive h2_server_outputs pass
// by pass. The peer's SETTINGS open every stream window wide and its
// WINDOW_UPDATE the connection's. The runtime's clock moves only when the
// test moves it (h2_one_advance), so a deadline expires on the pass the test
// chooses, however loaded the host.
H2_One :: struct {
	r:      Runtime,
	s:      ^H2_Server,
	st:     ^H2_Server_Stream,
	x:      ^Exchange_Body,
	peer:   H2_Pool_Peer,
	wire:   [dynamic]u8,
	fields: []hpack.Field,
	names:  []u8,
}

// block: the request's header block, sent with END_HEADERS, and END_STREAM
// when ended. settings: more of the peer's SETTINGS entries, sent in a second
// SETTINGS frame.
// scope: the connection's budget scope, the engine's and the driver's.
h2_one_init :: proc(
	o: ^H2_One,
	block: []u8,
	ended: bool,
	settings: []u8 = nil,
	scope: budget.Scope = {},
) {
	heap := runtime.heap_allocator()
	assert(init(&o.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	s := new(H2_Server, heap)
	o.s = s
	s._self = s
	s._driver.runtime = &o.r
	s._driver.allocator = heap
	s._driver.engine_ready = true
	s._driver.role = .Server
	limits := H2_SERVER_DEFAULT_LIMITS
	limits.streams = 1
	s._driver.limits = limits
	s._config.allocator = heap
	s._config.body_timeout = time.Hour
	s._config.response_timeout, s._config.response_idle_timeout = time.Hour, time.Hour
	s._config.body_min_rate = -1
	options := http2.Engine_Options {
		max_stream_capacity = 2,
		control_frame_bytes = 256,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
	}
	config := http2.Config {
		role                    = .Server,
		limits                  = limits,
		initial_stream_capacity = 2,
		scope                   = scope,
	}
	s._driver.scope = scope
	assert(http2.connection_init(&s._driver.engine, config, options, heap) == nil)
	o.fields = make([]hpack.Field, 32, heap)
	o.names = make([]u8, 4096, heap)
	s._driver.fields, s._driver.names = o.fields, o.names

	o.wire = make([dynamic]u8, heap)
	o.peer.out.allocator, o.peer.inbox.allocator = heap, heap
	append(&o.wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&o.wire, 4, 0, 0, []u8{0, 4, 0x7f, 0xff, 0xff, 0xff})
	if len(settings) > 0 {
		h2_pool_frame(&o.wire, 4, 0, 0, settings)
	}
	h2_pool_frame(&o.wire, 8, 0, 0, []u8{0x7f, 0xff, 0, 0})
	h2_pool_frame(&o.wire, 1, 4 | (1 if ended else 0), 1, block)
	handle: http2.Stream_Handle
	opened := false
	at := 0
	for _ in 0 ..< 1000 {
		fed := http2.connection_feed(&s._driver.engine, o.wire[at:], 1 << 20)
		assert(fed.error == nil)
		at += fed.consumed
		for {
			view, ok := http2.connection_poll(&s._driver.engine)
			if !ok {
				break
			}
			if event, is_headers := view.payload.(http2.Headers_Event); is_headers {
				handle, opened = event.stream, true
			}
			assert(http2.connection_event_release(&s._driver.engine, view.token) == nil)
		}
		h2_pool_drain(&s._driver.engine, &o.peer, 1 << 30)
		if at == len(o.wire) && opened && fed.status != .Yield {
			break
		}
	}
	assert(opened)
	clear(&o.peer.out)
	o.peer.parsed = 0

	o.x = new(Exchange_Body, heap)
	assert(exchange_init(o.x, .GET, {max_retained_bytes = 1 << 20}, heap) == nil)
	o.st = new(H2_Server_Stream, heap)
	o.st.server = s
	o.st.handle = handle
	o.st.exchange = o.x
	o.st.input.end = ended
	o.st.request.method = "GET"
	s._requests = make([]^H2_Server_Stream, 1, heap)
	s._high = len(s._requests)
	s._requests[0] = o.st
	h2_test_schedule(s)
}

h2_one_destroy :: proc(o: ^H2_One) {
	heap := runtime.heap_allocator()
	exchange_destroy(o.x)
	free(o.x, heap)
	free(o.st, heap)
	delete(o.s._requests, heap)
	assert(http2.connection_destroy(&o.s._driver.engine) == nil)
	h2_test_server_free(o.s, heap)
	delete(o.fields, heap)
	delete(o.names, heap)
	delete(o.wire)
	delete(o.peer.out)
	delete(o.peer.inbox)
	assert(destroy(&o.r) == nil)
}

// Moves the runtime's clock d on.
h2_one_advance :: proc(o: ^H2_One, d: time.Duration) {
	o.r.started._nsec -= i64(d)
}

// The request line GET / of authority a: :method GET, :scheme https, :path /,
// :authority a.
H2_ONE_GET :: [6]u8{0x82, 0x87, 0x84, 0x41, 0x01, 'a'}

// A response head within the server's own limits but over the peer's
// SETTINGS_MAX_HEADER_LIST_SIZE (1024 octets here, the head about 2100) can
// never be sent on this stream: the pass that finds it resets the stream with
// INTERNAL_ERROR and the request ends with .Capacity, instead of the head
// being retried on every pass until the stream's deadline.
@(test)
h2_server_resets_a_head_over_the_peers_list_size :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true, []u8{0, 6, 0, 0, 0x04, 0})
	defer h2_one_destroy(&o)
	heap := runtime.heap_allocator()
	value := make([]u8, 2000, heap)
	defer delete(value, heap)
	for &c in value {
		c = 'v'
	}
	headers := []http.Header{{"x-big", string(value)}}
	assert(exchange_respond(o.x, {status = 200, headers = headers, content_length = 0}) == nil)
	head := http.Response_Head{status = 200, headers = headers, content_length = 0}
	testing.expect_value(t, h2_response_head_check(&o.s._driver, head, "GET"), nil)

	passes := 0
	for passes < 8 && !o.st.request.closed {
		h2_server_outputs(o.s)
		h2_pool_drain(&o.s._driver.engine, &o.peer, 1 << 30)
		passes += 1
	}
	testing.expectf(t, o.st.request.closed && o.st.request.reset, "the stream is open after %d passes", passes)
	testing.expect(t, !o.st.head_sent, "no head was sent")
	testing.expect_value(t, h2_server_closed(o.st), Error(.Capacity))

	frames := h2_wire_frames(o.peer.out[:], heap)
	defer delete(frames, heap)
	resets := 0
	for frame in frames {
		testing.expectf(t, frame.kind != 1 || frame.stream != 1, "a HEADERS frame went out on stream 1: %v", frames)
		if frame.kind == 3 && frame.stream == 1 {
			resets += 1
		}
	}
	testing.expect_value(t, resets, 1)
}

// A deadline the handler fixed (h2_response_deadline) is not moved by
// anything the stream does, so the check once more 1 ms on that an expired
// deadline gets (input before timers) does not apply to it: the response
// queuing a frame on every pass, which sets the stream's deadline back to the
// fixed one, does not re-grant it pass after pass. The stream is reset on the
// first pass past its deadline.
@(test)
h2_server_resets_a_fixed_deadline_while_frames_keep_leaving :: proc(t: ^testing.T) {
	CHUNK :: 16384
	PASSES :: 16
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	heap := runtime.heap_allocator()
	assert(exchange_respond(o.x, {status = 200, content_length = -1}) == nil)
	body := make([]u8, 2 * PASSES * CHUNK, heap)
	defer delete(body, heap)
	chunk, made := owned.copy_bounded(body, len(body), heap)
	assert(made == nil)
	assert(exchange_submit(o.x, &chunk) == .Accepted)
	o.st.deadline_set, o.st.deadline_fixed = true, deadline_after(&o.r, time.Second)
	o.st.deadline = h2_server_stream_deadline(o.s, o.st)

	// The head and a first frame leave before the deadline.
	for _ in 0 ..< 4 {
		h2_server_outputs(o.s)
		h2_pool_drain(&o.s._driver.engine, &o.peer, 1 << 30)
	}
	testing.expect(t, o.st.head_sent && o.st.sent > 0 && !o.st.request.closed, "the response began")
	h2_one_advance(&o, 2 * time.Second)
	passes := 0
	for passes < PASSES && !o.st.request.closed {
		sent := o.st.sent
		h2_server_outputs(o.s)
		h2_pool_drain(&o.s._driver.engine, &o.peer, 1 << 30)
		h2_one_advance(&o, 10 * time.Millisecond)
		passes += 1
		if o.st.request.closed {
			break
		}
		testing.expectf(t, o.st.sent > sent, "pass %d queued no frame", passes)
	}
	testing.expectf(t, o.st.request.closed && o.st.request.reset, "not reset after %d passes past its deadline (%d octets sent)", passes, o.st.sent)
	testing.expect_value(t, passes, 1)
	testing.expect_value(t, o.st.reason, Error(.Deadline_Exceeded))
}

// A response idle deadline found expired on a pass is judged once more on the
// next pass, not on a clock 1 ms on: the pass's write goes first, so a stream
// that moved (here, an event its handler queued while the task was not
// running) is kept, and one that did not is reset on the next pass however
// little time passed. With the old 1 ms re-check, a task preempted for 1 ms
// between the re-check and the judgment reset the first stream before its
// DATA left, and the second was not reset until 1 ms had passed. The
// runtime's clock moves only when the test moves it.
@(test)
h2_server_judges_an_expired_deadline_on_the_next_pass :: proc(t: ^testing.T) {
	for moves in ([]bool{true, false}) {
		o: H2_One
		block := H2_ONE_GET
		h2_one_init(&o, block[:], true)
		o.s._config.response_idle_timeout = time.Second
		heap := runtime.heap_allocator()
		assert(exchange_respond(o.x, {status = 200, content_length = -1}) == nil)
		for _ in 0 ..< 4 {
			h2_server_outputs(o.s)
			h2_pool_drain(&o.s._driver.engine, &o.peer, 1 << 30)
		}
		testing.expectf(t, o.st.head_sent && o.st.sent == 0 && !o.st.request.closed, "moves %v: the head left alone", moves)

		h2_one_advance(&o, 2 * time.Second)
		if moves {
			event := "data: 1\n\n"
			chunk, made := owned.copy_bounded(transmute([]u8)event, len(event), heap)
			assert(made == nil)
			assert(exchange_submit(o.x, &chunk) == .Accepted)
		}
		h2_server_outputs(o.s)
		h2_pool_drain(&o.s._driver.engine, &o.peer, 1 << 30)
		testing.expectf(t, !o.st.request.closed, "moves %v: reset on the pass that found the deadline expired", moves)
		if moves {
			testing.expect_value(t, o.st.sent, i64(9))
		}

		h2_server_outputs(o.s)
		h2_pool_drain(&o.s._driver.engine, &o.peer, 1 << 30)
		if moves {
			testing.expect(t, !o.st.request.closed, "the stream that moved was reset")
		} else {
			testing.expect(t, o.st.request.closed && o.st.request.reset, "the stream that did not move was not reset on the next pass")
			testing.expect_value(t, o.st.reason, Error(.Deadline_Exceeded))
		}
		h2_one_destroy(&o)
	}
}

// The write stall's bound (close_timeout) holds on a connection whatever its
// earlier stalls charged: each stall begins an account of its own. A
// connection whose writes stalled for 30 h in all, 2 s at a time, is still cut
// once a stall lasts close_timeout. The runtime's clock moves only when the
// test moves it.
@(test)
h2_driver_write_stall_restarts_per_stall :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	d := new(H2_Driver)
	defer free(d)
	d.runtime = &r
	d.engine_ready = true
	d.close_timeout = 3 * time.Second
	advance :: proc(r: ^Runtime, d: time.Duration) {
		r.started._nsec -= i64(d)
	}

	// 30 h of stalls of 2 s each, ticked on time, none past the bound.
	for _ in 0 ..< 30 * 60 * 30 {
		h2_driver_stall_begin(d)
		for _ in 0 ..< 2 {
			advance(&r, time.Second)
			h2_driver_write_stall(d)
		}
		h2_driver_stall_end(d)
		if d.peer_gone {
			break
		}
	}
	testing.expect(t, !d.peer_gone, "a stall within close_timeout cut the connection")

	h2_driver_stall_begin(d)
	ticks := 0
	for ticks < 10 && !d.peer_gone {
		advance(&r, time.Second)
		h2_driver_write_stall(d)
		ticks += 1
	}
	testing.expect(t, d.peer_gone, "a stall past close_timeout after 30 h of stalls was not cut")
	testing.expect_value(t, ticks, 3)
	testing.expect_value(t, d.error, Error(.Deadline_Exceeded))
}

// body_min_rate charges only while the server wants the body: a request with
// expect: 100-continue whose handler has not read yet (no 100 sent) is not
// charged, however long the handler takes, as a compliant client sends
// nothing until the 100. Once the handler reads and the 100 goes, a client
// that sends below the rate is cut as any other.
@(test)
h2_server_body_rate_waits_for_the_continue :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], false)
	defer h2_one_destroy(&o)
	o.s._config.body_min_rate = 1000
	o.s._config.body_rate_grace = 2 * time.Second
	o.st.expects_continue = true

	for i in 0 ..< 30 {
		if !testing.expectf(t, h2_server_body_rate(o.s, o.st), "charged %d s before the handler read", i) {
			return
		}
		h2_one_advance(&o, time.Second)
	}
	testing.expect_value(t, o.st.rate.charged, time.Duration(0))

	// The handler's first read sent the 100: the body is wanted from now.
	o.st.expects_continue = false
	ticks := 0
	for ticks < 30 && h2_server_body_rate(o.s, o.st) {
		h2_one_advance(&o, time.Second)
		o.st.received += 100
		ticks += 1
	}
	testing.expectf(t, ticks < 30, "a body below the rate was not cut")
	testing.expectf(t, ticks >= 2, "cut after %d ticks, within the grace", ticks)
}

// The time handlers run is the server's: neither the request body's account
// (body_min_rate) nor the connection's output account (response_min_rate) is
// charged for it, while the wait before them is. The handler here takes 1.5 s
// of the runtime's clock on each call, with both gates open (the runtime's
// real clock still runs beneath the test's moves, so the bound on the charge
// is the waits plus the real time the loop took, never a fixed span).
@(test)
h2_server_rate_accounts_skip_handler_time :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], false)
	defer h2_one_destroy(&o)
	o.s._config.body_min_rate = 1000
	o.s._config.body_rate_grace = time.Hour
	o.s._user = &o
	o.s._handler = proc(s: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result {
		h2_one_advance(cast(^H2_One)user, 1500 * time.Millisecond)
		return .Waiting
	}
	d := &o.s._driver
	// Before either account begins: each charges the real time from its own
	// start, so the bound must count from before both.
	started := time.tick_now()
	http.rate_begin(&d.output, 1000, time.Hour)
	d.output_blocked, d.output_charged = true, true

	testing.expect(t, h2_server_body_rate(o.s, o.st), "the body's account began")
	h2_driver_output_tick(d)
	for _ in 0 ..< 4 {
		// 200 ms waited on the client, then a handler call.
		h2_one_advance(&o, 200 * time.Millisecond)
		h2_server_mark(o.st)
		h2_server_run_handlers(o.s)
		testing.expect(t, h2_server_body_rate(o.s, o.st), "the body's account failed")
		h2_driver_output_tick(d)
	}
	// The waits, 800 ms, and at most the real time the loop took; charged with
	// the handlers, each call would have cost a tick (one second, 4 s in all)
	// whatever the host's speed.
	real := time.tick_since(started)
	for charged in ([]time.Duration{o.st.rate.charged, d.output.charged}) {
		testing.expectf(t, charged >= 800 * time.Millisecond && charged <= 800 * time.Millisecond + real, "charged %v for 800 ms of waits and %v of real time", charged, real)
	}
}

// The rate accounts read the clock only for an account the client is waited
// on: one that is not charges nothing at its next tick, which sets its clock,
// so neither ticking nor skipping it needs a read. A waiting account, the
// connection's output or a request body's, is ticked on the pass's clock.
@(test)
h2_server_rate_accounts_read_the_clock_only_for_a_waiting_account :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], false)
	defer h2_one_destroy(&o)
	d := &o.s._driver
	d.passing = true
	defer d.passing, d.clock = false, {}
	http.rate_begin(&d.output, 1000, time.Hour)
	o.st.rate_begun = true
	o.s._rated += 1
	http.rate_begin(&o.st.rate, 1000, time.Hour)

	h2_server_rate_accounts(o.s, false)
	h2_server_rate_accounts(o.s, true)
	testing.expect_value(t, d.clock, Deadline{})
	testing.expect_value(t, d.output.last, 0)
	testing.expect_value(t, o.st.rate.last, 0)

	http.rate_tick(&o.st.rate, 1, true)
	h2_server_rate_accounts(o.s, false)
	testing.expect(t, d.clock != {}, "a waiting body: the clock is read")
	testing.expect_value(t, o.st.rate.last, d.clock.at)
	testing.expect_value(t, d.output.last, 0)

	d.clock = {}
	http.rate_tick(&o.st.rate, 1, false)
	http.rate_tick(&d.output, 1, true)
	h2_server_rate_accounts(o.s, true)
	testing.expect(t, d.clock != {}, "a waiting output: the clock is read")
	testing.expect_value(t, d.output.last, d.clock.at)
	testing.expect_value(t, o.st.rate.last, 1)
}

// A deadline a handler sets within a pass counts from the handler's call, not
// from the pass's clock: here the pass began a second before the handler ran
// (as after slow handlers before it), and the handler's one-second deadline
// still lies a second past the time it was called.
@(test)
h2_server_handler_deadlines_count_from_the_call :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], false)
	defer h2_one_destroy(&o)
	H2_Clock_Probe :: struct {
		o:        ^H2_One,
		deadline: Deadline,
	}
	probe := H2_Clock_Probe{o = &o}
	o.s._user = &probe
	o.s._handler = proc(s: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result {
		probe := cast(^H2_Clock_Probe)user
		probe.deadline = h2_driver_after(&s._driver, time.Second)
		return .Waiting
	}
	d := &o.s._driver
	d.passing = true
	testing.expect(t, h2_driver_now(d) != {}, "the pass's clock")
	defer d.passing, d.clock = false, {}
	h2_one_advance(&o, time.Second)
	called := deadline_after(&o.r, time.Second)
	h2_server_mark(o.st)
	h2_server_run_handlers(o.s)
	testing.expectf(t, probe.deadline.at >= called.at, "the deadline came %v early", time.Duration(called.at - probe.deadline.at))
}

// The output rule reads the clock only while the client is waited on (the
// account's gate was open since its last tick, or is now): a busy connection
// whose writes all went out ticks nothing and sets no check.
@(test)
h2_driver_output_rate_reads_the_clock_only_while_waiting :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], false)
	defer h2_one_destroy(&o)
	d := &o.s._driver
	d.output_rate, d.output_grace = 1000, time.Hour
	d.hooks = {
		owner = o.s,
		busy = proc(owner: rawptr) -> bool { return true },
		rated = proc(owner: rawptr) -> bool { return true },
	}
	d.passing = true
	defer d.passing, d.clock = false, {}
	http.rate_begin(&d.output, d.output_rate, d.output_grace)

	testing.expect(t, !h2_driver_output_rate(d), "nothing failed")
	testing.expect_value(t, d.clock, Deadline{})
	testing.expect_value(t, d.output_check, Deadline{})

	d.output_blocked = true
	testing.expect(t, !h2_driver_output_rate(d), "nothing failed")
	testing.expect(t, d.clock != {}, "a refused write: the clock is read")
	testing.expect_value(t, d.output.last, d.clock.at)
	testing.expect(t, d.output.waiting, "the client is waited on")
	testing.expect(t, d.output_check != {}, "the next tick is set")

	d.output_blocked, d.output_charged = false, false
	d.clock = {}
	testing.expect(t, !h2_driver_output_rate(d), "nothing failed")
	testing.expect(t, d.clock != {}, "the wait since the last tick is charged")
	testing.expect(t, !d.output.waiting, "no longer waited on")
}

// A handler that answers within its call reads no clock for the answer's
// deadline: the deadline is set at the request's visit after the handlers,
// on the clock read then, so it counts from no earlier than the answer.
// Here the pass began a second before the handler ran, as after slow
// handlers before it.
@(test)
h2_server_answer_in_a_handler_sets_its_deadline_at_the_visit :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	H2_Answer_Probe :: struct {
		o:        ^H2_One,
		clock:    Deadline,
		pending:  bool,
		deadline: Deadline,
	}
	probe := H2_Answer_Probe{o = &o}
	o.s._user = &probe
	o.s._handler = proc(s: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result {
		probe := cast(^H2_Answer_Probe)user
		st := probe.o.st
		before := st.deadline
		h2_server_answer(s, st, probe.o.x)
		probe.clock, probe.pending = s._driver.clock, st.deadline_pending
		probe.deadline = st.deadline
		assert(st.deadline == before)
		return .Waiting
	}
	o.st.exchange = nil
	assert(exchange_respond(o.x, {status = 200, content_length = 0}) == nil)
	d := &o.s._driver
	d.passing = true
	testing.expect(t, h2_driver_now(d) != {}, "the pass's clock")
	defer d.passing, d.clock = false, {}
	h2_one_advance(&o, time.Second)
	called := deadline_after(&o.r, o.s._config.response_idle_timeout)

	h2_server_mark(o.st)
	h2_server_run_handlers(o.s)
	testing.expect_value(t, probe.clock, Deadline{})
	testing.expect(t, probe.pending, "the deadline waits for the visit")

	h2_server_outputs(o.s)
	testing.expect(t, !o.st.deadline_pending, "set at the visit")
	testing.expect(t, !o.st.request.closed, "the answer stands")
	testing.expectf(t, o.st.deadline.at >= called.at, "the deadline came %v early", time.Duration(called.at - o.st.deadline.at))
	testing.expect_value(t, o.st.deadline.epoch, called.epoch)
}

// request_cookies_join writes the cookie values in field order, joined with
// "; ", as many octets as request_cookies_size counted, and moves the cursor.
@(test)
request_cookies_join_joins_in_field_order :: proc(t: ^testing.T) {
	fields := []hpack.Field {
		{"cookie", "a=1", true},
		{"accept", "*/*", false},
		{"cookie", "", true},
		{"cookie", "b=2", true},
		{"cookie", "c=3", true},
	}
	_, size := request_cookies_size(fields)
	storage := make([]u8, size + 4)
	defer delete(storage)
	at := 2
	joined := request_cookies_join(storage, &at, fields)
	testing.expect_value(t, joined, "a=1; b=2; c=3")
	testing.expect_value(t, len(joined), size)
	testing.expect_value(t, at, 2 + size)
}

// Every body chunk a facade submits is frame_payload_bytes long, and a send pool
// that cannot hold one refuses each as "retry later" until the deadline.
@(test)
h2_limits_send_pool_holds_one_chunk :: proc(t: ^testing.T) {
	limits := H2_SERVER_DEFAULT_LIMITS
	testing.expect(t, h2_limits_send_pool_valid(limits))
	limits.retained_body_bytes = limits.frame_payload_bytes
	testing.expect(t, h2_limits_send_pool_valid(limits))

	for bytes in ([3]int{0, 1, limits.frame_payload_bytes - 1}) {
		limits.retained_body_bytes = bytes
		testing.expectf(t, !h2_limits_send_pool_valid(limits), "%d bytes hold no chunk", bytes)
	}
}

// The walks over a server's requests stop at the last slot in use, which
// falls back over the free slots below it as requests are released, and the
// rate accounts count the requests whose body rate began.
@(test)
h2_server_release_lowers_the_slots_in_use :: proc(t: ^testing.T) {
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	slots: [4]^H2_Server_Stream
	s._requests = slots[:]
	s._high = len(s._requests)
	s._driver.allocator = context.allocator
	for i in 0 ..< 3 {
		s._requests[i] = new(H2_Server_Stream)
		s._requests[i].slot = i
	}
	s._high = 3
	s._requests[1].rate_begun = true
	s._rated = 1
	testing.expect_value(t, len(h2_server_slots(s)), 3)

	h2_server_release(s, s._requests[2])
	testing.expect_value(t, len(h2_server_slots(s)), 2)
	h2_server_release(s, s._requests[0])
	testing.expect_value(t, len(h2_server_slots(s)), 2)
	testing.expect_value(t, s._rated, 1)
	h2_server_release(s, s._requests[1])
	testing.expect_value(t, len(h2_server_slots(s)), 0)
	testing.expect_value(t, s._rated, 0)
	// The released records were kept for the next requests; h2_server_destroy
	// would free them.
	testing.expect_value(t, s._spares, 3)
}

// A request is found by its stream's engine slot, without a walk over the
// requests: the handle must match whole, so a stream that used the slot
// before, or one on another slot, finds nothing.
@(test)
h2_server_find_looks_up_the_engine_slot :: proc(t: ^testing.T) {
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	a, b: H2_Server_Stream
	a.handle = {owner_id = 1, slot = 2, generation = 5, stream_id = 7}
	b.handle = {owner_id = 1, slot = 0, generation = 1, stream_id = 9}
	requests := [2]^H2_Server_Stream{&a, &b}
	s._requests = requests[:]
	s._high = len(s._requests)
	by_slot: [4]^H2_Server_Stream
	h2_test_index(s, by_slot[:])

	testing.expect(t, h2_server_find(s, a.handle) == &a, "found by slot 2")
	testing.expect(t, h2_server_find(s, b.handle) == &b, "found by slot 0")
	stale := a.handle
	stale.generation, stale.stream_id = 4, 5
	testing.expect(t, h2_server_find(s, stale) == nil, "an earlier stream of the slot")
	testing.expect(t, h2_server_find(s, {owner_id = 1, slot = 3, stream_id = 11}) == nil, "an empty slot")
	testing.expect(t, h2_server_find(s, {owner_id = 1, slot = 9, stream_id = 13}) == nil, "past the index")
	testing.expect(t, h2_server_find(s, {}) == nil, "no stream")
}

// A request takes the first free slot, searched from the slot after the last
// one taken, or the one last freed when it lies lower: every slot below that
// point is in use.
@(test)
h2_server_free_slot_is_the_first_one_free :: proc(t: ^testing.T) {
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	slots: [4]^H2_Server_Stream
	s._requests = slots[:]
	s._driver.allocator = context.allocator
	testing.expect_value(t, h2_server_free_slot(s), 0)
	for i in 0 ..< 4 {
		s._requests[i] = new(H2_Server_Stream)
		s._requests[i].slot = i
		s._slot_from, s._high = i + 1, i + 1
	}
	testing.expect_value(t, h2_server_free_slot(s), -1)

	h2_server_release(s, s._requests[2])
	testing.expect_value(t, s._slot_from, 2)
	testing.expect_value(t, h2_server_free_slot(s), 2)
	h2_server_release(s, s._requests[1])
	testing.expect_value(t, s._slot_from, 1)
	testing.expect_value(t, h2_server_free_slot(s), 1)
	h2_server_release(s, s._requests[3])
	testing.expect_value(t, s._slot_from, 1)
	testing.expect_value(t, h2_server_free_slot(s), 1)
	h2_server_release(s, s._requests[0])
	testing.expect_value(t, h2_server_free_slot(s), 0)
}

// Within a pass the driver's deadlines are set and judged on the clock it
// first read, read only when one is; outside one they read the clock.
@(test)
h2_driver_judges_a_pass_on_its_clock :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	d: H2_Driver
	d.runtime = &r
	before := deadline_after(&r, 0)
	testing.expect(t, h2_driver_now(&d).at >= before.at, "no pass: the clock is read")

	d.passing = true
	testing.expect_value(t, d.clock, Deadline{})
	testing.expect(t, h2_driver_now(&d).at >= before.at, "read when first used")
	d.clock = before
	testing.expect_value(t, h2_driver_now(&d), d.clock)
	testing.expect_value(t, h2_driver_after(&d, time.Second).at, d.clock.at + i64(time.Second))
	testing.expect_value(t, h2_driver_after(&d, -time.Second), d.clock)
	// A deadline the system clock passes, which the pass's clock has not.
	later := Deadline{at = before.at + 1, epoch = r.epoch}
	for deadline_after(&r, 0).at <= later.at {
	}
	testing.expect(t, !h2_driver_expired(&d, later), "judged on the pass's clock")
	testing.expect(t, h2_driver_expired(&d, d.clock), "the pass's own time")
	testing.expect(t, !h2_driver_expired(&d, {}), "no deadline")
	testing.expect(t, h2_driver_expired(&d, {at = 1, epoch = r.epoch + 1}), "another runtime's")

	h2_driver_forget_clock(&d)
	testing.expect_value(t, d.clock, Deadline{})
	testing.expect(t, h2_driver_expired(&d, later), "forgotten: the clock is read again")
	d.passing, d.clock = false, before
	testing.expect(t, h2_driver_expired(&d, later), "no pass: the clock is read")
}

// A freed request record is kept for the next request, zeroed when it is
// taken again, up to H2_SPARE_STREAMS of them; the ones past that are freed.
@(test)
h2_server_keeps_freed_request_records :: proc(t: ^testing.T) {
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	s._driver.allocator = context.allocator
	records: [H2_SPARE_STREAMS + 1]^H2_Server_Stream
	for &st in records {
		st = h2_server_stream_new(s)
		assert(st != nil)
	}
	last := records[H2_SPARE_STREAMS - 1]
	last.dirty, last.offset = true, 7
	for st in records {
		h2_server_free_stream(s, st)
	}
	testing.expect_value(t, s._spares, H2_SPARE_STREAMS)

	again := h2_server_stream_new(s)
	testing.expect_value(t, s._spares, H2_SPARE_STREAMS - 1)
	testing.expect(t, again == last, "the record kept last")
	testing.expect(t, !again.dirty && again.offset == 0, "a zero record")
	h2_server_free_stream(s, again)
}

// The walks over a driver's tunnels stop at the last slot in use: a tunnel
// takes the first free slot, and the slots in use fall back as they are
// released.
@(test)
h2_tunnel_release_lowers_the_slots_in_use :: proc(t: ^testing.T) {
	d: H2_Driver
	d.allocator = context.allocator
	tunnels: [4]^H2_Tunnel_State
	d.tunnels = tunnels[:]
	states: [3]^H2_Tunnel_State
	for &state, i in states {
		ok: bool
		state, ok = h2_tunnel_create(&d, {stream_id = u32(2 * i + 1)}, nil)
		assert(ok)
	}
	testing.expect_value(t, len(h2_driver_tunnel_slots(&d)), 3)

	h2_tunnel_release(&d, states[2])
	testing.expect_value(t, len(h2_driver_tunnel_slots(&d)), 2)
	h2_tunnel_release(&d, states[0])
	testing.expect_value(t, len(h2_driver_tunnel_slots(&d)), 2)
	// The first free slot is taken again.
	again, ok := h2_tunnel_create(&d, {stream_id = 7}, nil)
	assert(ok)
	testing.expect(t, d.tunnels[0] == again, "the first free slot")
	h2_tunnel_release(&d, states[1])
	testing.expect_value(t, len(h2_driver_tunnel_slots(&d)), 1)
	h2_tunnel_release(&d, again)
	testing.expect_value(t, len(h2_driver_tunnel_slots(&d)), 0)
}

// Frees an H2_Server a test made with new, not through h2_server_destroy:
// the request records it kept for its next requests, then itself.
h2_test_server_free :: proc(s: ^H2_Server, allocator: mem.Allocator) {
	h2_server_free_spares(s)
	delete(s._schedule, s._config.allocator)
	free(s, allocator)
}

// Indexes the requests a test put in s._requests by hand under their engine
// slots, in by_slot, as h2_server_open does: h2_server_find finds them there.
h2_test_index :: proc(s: ^H2_Server, by_slot: []^H2_Server_Stream) {
	s._by_slot = by_slot
	for st in h2_server_slots(s) {
		if st != nil {
			h2_server_slot_set(s, st)
		}
	}
}

// Reserves the output schedule of a server a test put together, as
// h2_server_begin does, for _requests_max requests and at least every
// engine slot up to 8 (the fixtures' engines hold fewer). The block comes
// from the configured allocator (the heap when none is), and
// h2_test_server_free frees it.
h2_test_reserve :: proc(s: ^H2_Server) {
	if s._config.allocator.procedure == nil {
		s._config.allocator = runtime.heap_allocator()
	}
	s._requests_max = max(s._requests_max, len(s._requests), 8)
	assert(h2_server_reserve(s, s._requests_max, s._config.allocator) == nil)
}

// Puts the requests a test put in s._requests by hand into the output
// schedule, as h2_server_open does, and on the ready list, and turns on the
// engine's output watch (h2_server_schedule), as h2_server_begin does.
h2_test_schedule :: proc(s: ^H2_Server) {
	h2_test_reserve(s)
	h2_server_schedule(s)
	for st in h2_server_slots(s) {
		if st == nil {
			continue
		}
		h2_server_slot_set(s, st)
		h2_server_ready(st)
	}
}

// A Binding on scope and one allocation of size octets from it.
H2_Movable_Source :: struct {
	binding: budget.Binding,
	storage: []u8,
}

h2_movable_source :: proc(scope: budget.Scope, size: int) -> H2_Movable_Source {
	binding, created := budget.create(scope)
	assert(created == nil)
	storage, allocated := mem.alloc_bytes(size, allocator = budget.allocator(binding))
	assert(allocated == nil)
	return {binding, storage}
}

h2_movable_source_free :: proc(source: ^H2_Movable_Source) {
	_ = mem.free_bytes(source.storage, budget.allocator(source.binding))
	budget.binding_release(&source.binding)
}

// Without a connection scope only the server's own allocator's chunks move:
// the engine's copies come from it, and its charge is nobody's.
@(test)
h2_server_body_movable_unscoped_takes_the_servers_allocations :: proc(t: ^testing.T) {
	s: H2_Server
	s._driver.allocator = runtime.heap_allocator()
	s._driver.limits.frame_payload_bytes = 16
	storage: [32]u8
	chunk := owned.Chunk {
		data      = storage[:8],
		storage   = storage[:16],
		allocator = runtime.heap_allocator(),
	}
	testing.expect(t, h2_server_body_movable(&s, &chunk))
	// Storage past a frame's payload, though its data is shorter.
	chunk.storage = storage[:17]
	testing.expect(t, !h2_server_body_movable(&s, &chunk))
	// A budget allocation: the engine would charge it to no scope.
	root, rooted := budget.create_root({bytes = 1 << 20})
	assert(rooted == .None)
	defer budget.release_scope(&root)
	source := h2_movable_source(root, 16)
	defer h2_movable_source_free(&source)
	managed := owned.Chunk {
		data      = source.storage[:8],
		storage   = source.storage,
		allocator = budget.allocator(source.binding),
	}
	testing.expect(t, !h2_server_body_movable(&s, &managed))
	// Any other allocator, or a custom release, is its owner's.
	chunk.storage = storage[:16]
	chunk.allocator = context.temp_allocator
	testing.expect(t, !h2_server_body_movable(&s, &chunk))
	chunk.allocator = {}
	chunk.release = proc(storage: []u8, user_data: rawptr) {}
	testing.expect(t, !h2_server_body_movable(&s, &chunk))
}

// With a connection scope a chunk moves only when it is a whole allocation a
// scope within the connection's charges (a request's, or the connection's
// own): the engine then keeps it as it is charged. One a sibling scope (a
// tenant) or another root charges would be rebound to the connection or
// refused; one that is part of an allocation would be refused; one of an
// unmanaged allocator would be charged anew.
@(test)
h2_server_body_movable_scoped_takes_what_the_connection_covers :: proc(t: ^testing.T) {
	root, rooted := budget.create_root({bytes = 1 << 20})
	assert(rooted == .None)
	defer budget.release_scope(&root)
	connection, made := budget.create_child(root, {bytes = 1 << 16})
	assert(made == .None)
	defer budget.release_scope(&connection)
	request, child := budget.create_child(connection, {bytes = 1 << 16})
	assert(child == .None)
	defer budget.release_scope(&request)
	sibling, sibling_made := budget.create_child(root, {bytes = 1 << 16})
	assert(sibling_made == .None)
	defer budget.release_scope(&sibling)
	other_root, other_made := budget.create_root({bytes = 1 << 20})
	assert(other_made == .None)
	defer budget.release_scope(&other_root)

	s: H2_Server
	s._driver.allocator = runtime.heap_allocator()
	s._driver.limits.frame_payload_bytes = 16
	s._driver.scope = connection
	Case :: struct {
		scope:   budget.Scope,
		size:    int,
		movable: bool,
	}
	cases := []Case {
		{request, 16, true},
		{connection, 16, true},
		{sibling, 16, false},
		{other_root, 16, false},
		// Part of an allocation.
		{request, 32, false},
	}
	for c in cases {
		source := h2_movable_source(c.scope, c.size)
		chunk := owned.Chunk {
			data      = source.storage[:8],
			storage   = source.storage[:16],
			allocator = budget.allocator(source.binding),
		}
		testing.expectf(t, h2_server_body_movable(&s, &chunk) == c.movable, "%v", c)
		h2_movable_source_free(&source)
	}
	storage: [16]u8
	unmanaged := owned.Chunk {
		data      = storage[:8],
		storage   = storage[:],
		allocator = runtime.heap_allocator(),
	}
	testing.expect(t, !h2_server_body_movable(&s, &unmanaged))
}

// The dirty list keeps the streams in the order they were marked, once each
// however often they are marked, and lets one go from anywhere on it.
@(test)
h2_server_dirty_list_keeps_mark_order :: proc(t: ^testing.T) {
	s: H2_Server
	streams: [4]H2_Server_Stream
	for &st in streams {
		st.server = &s
	}
	h2_server_mark(&streams[2])
	h2_server_mark(&streams[0])
	h2_server_mark(&streams[2])
	h2_server_mark(&streams[1])
	h2_server_mark(&streams[3])
	h2_server_dirty_remove(&s, &streams[1])
	testing.expect(t, !streams[1].queued && streams[1].dirty, "removed, still dirty")
	h2_server_dirty_remove(&s, &streams[3])
	order: [dynamic]int
	defer delete(order)
	for st := h2_server_unmark(&s); st != nil; st = h2_server_unmark(&s) {
		append(&order, int(uintptr(st) - uintptr(&streams[0])) / size_of(H2_Server_Stream))
	}
	testing.expect_value(t, len(order), 2)
	testing.expect(t, len(order) == 2 && order[0] == 2 && order[1] == 0, "mark order")
	testing.expect(t, s._dirty_head == nil && s._dirty_tail == nil, "empty")
	// A stream taken off is marked again at the end.
	h2_server_mark(&streams[3])
	h2_server_mark(&streams[1])
	testing.expect(t, h2_server_unmark(&s) == &streams[3])
	testing.expect(t, h2_server_unmark(&s) == &streams[1])
}

// A handler pass calls only the handlers of marked streams, and one that
// keeps yielding H2_HANDLER_YIELDS times, then waits for the next pass.
@(test)
h2_server_run_handlers_calls_marked_streams_once_a_pass :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], false)
	defer h2_one_destroy(&o)
	calls := 0
	o.s._user = &calls
	o.s._handler = proc(s: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result {
		(cast(^int)user)^ += 1
		return .Yield
	}
	testing.expect(t, !h2_server_run_handlers(o.s), "nothing marked")
	testing.expect_value(t, calls, 0)
	h2_server_mark(o.st)
	testing.expect(t, h2_server_run_handlers(o.s))
	testing.expect_value(t, calls, H2_HANDLER_YIELDS)
	testing.expect(t, o.st.queued && o.st.dirty, "marked for the next pass")
	testing.expect(t, h2_server_run_handlers(o.s))
	testing.expect_value(t, calls, 2 * H2_HANDLER_YIELDS)
}

// A response body chunk the connection's scope does not cover goes out as a
// copy, as it did before chunks moved to the engine: one of another root's
// Binding, and one that is part of an allocation of the request's own, are
// both sent whole, the stream not reset (the engine refuses to take either
// as it is). A sibling scope's chunk keeps its own charge: it is copied,
// never rebound to the connection (h2_server_body_movable).
@(test)
h2_server_sends_a_body_its_scope_does_not_cover :: proc(t: ^testing.T) {
	root, rooted := budget.create_root({bytes = 1 << 22, streams = 64, jobs = 64})
	assert(rooted == .None)
	defer budget.release_scope(&root)
	connection, made := budget.create_child(root, {bytes = 1 << 21, streams = 64, jobs = 64})
	assert(made == .None)
	defer budget.release_scope(&connection)
	other_root, other_made := budget.create_root({bytes = 1 << 20})
	assert(other_made == .None)
	defer budget.release_scope(&other_root)
	request, child := budget.create_child(connection, {bytes = 1 << 16})
	assert(child == .None)
	defer budget.release_scope(&request)

	Case :: struct {
		scope:         budget.Scope,
		size, storage: int,
	}
	for c in ([]Case{{other_root, 12, 12}, {request, 12, 32}}) {
		o: H2_One
		block := H2_ONE_GET
		h2_one_init(&o, block[:], true, nil, connection)
		source := h2_movable_source(c.scope, c.storage)
		for &octet, i in source.storage {
			octet = u8('a' + i % 26)
		}
		// The whole allocation, or the first 16 octets of a larger one.
		chunk := owned.Chunk {
			data      = source.storage[:c.size],
			storage   = source.storage[:min(c.storage, 16)],
			allocator = budget.allocator(source.binding),
		}
		assert(exchange_respond(o.x, {status = 200, content_length = i64(c.size)}) == nil)
		assert(exchange_submit(o.x, &chunk) == .Accepted)
		assert(exchange_finish(o.x) == nil)
		for passes := 0; passes < 8 && !o.st.final_sent && !o.st.request.closed; passes += 1 {
			h2_server_outputs(o.s)
			h2_pool_drain(&o.s._driver.engine, &o.peer, 1 << 30)
		}
		testing.expectf(t, o.st.final_sent && !o.st.request.closed, "%v: the response was not sent whole", c)
		frames := h2_wire_frames(o.peer.out[:], runtime.heap_allocator())
		data := 0
		for frame in frames {
			testing.expectf(t, frame.kind != 3, "%v: the stream was reset", c)
			if frame.kind == 0 && frame.stream == 1 {
				data += frame.length
			}
		}
		testing.expect_value(t, data, c.size)
		delete(frames, runtime.heap_allocator())
		h2_one_destroy(&o)
		budget.binding_release(&source.binding)
	}
}

// A pass that ends its resume while a burst of input holds the output writes
// nothing, unless a control frame waits: a PING's acknowledgement (or a
// WINDOW_UPDATE the peer may be blocked on) goes out in the pass that queued
// it.
@(test)
h2_driver_write_due_never_holds_a_control_frame :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	d := &o.s._driver
	status, _ := http2.connection_output_status(&d.engine)
	testing.expect_value(t, status.count, 0)
	// The feed left input over: the output is held.
	d.fed_yield, d.ingress_len, d.held_resumes = true, 1, 0
	defer d.ingress_len = 0
	testing.expect(t, h2_driver_output_held(d))
	testing.expect(t, !h2_driver_write_due(d, true, true), "held, with no control frame")
	ping: [dynamic]u8
	defer delete(ping)
	h2_pool_frame(&ping, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, 8})
	fed := http2.connection_feed(&d.engine, ping[:], 1 << 20)
	testing.expect_value(t, fed.consumed, len(ping))
	status, _ = http2.connection_output_status(&d.engine)
	testing.expect_value(t, status.control, 1)
	testing.expect(t, h2_driver_write_due(d, true, true), "the PING's acknowledgement")
}

// Engine work left over gets one more pass when nothing else moved, and a
// second such pass in a row yields the task (h2_driver_more).
@(test)
h2_driver_more_bounds_leftover_engine_work :: proc(t: ^testing.T) {
	d: H2_Driver
	engine_only := false
	testing.expect(t, h2_driver_more(&d, true, &engine_only), "progress stays progress")
	testing.expect(t, !h2_driver_more(&d, false, &engine_only), "nothing left over")
	d.engine_more = true
	testing.expect(t, h2_driver_more(&d, false, &engine_only), "one more pass")
	testing.expect(t, engine_only && !d.yield)
	testing.expect(t, !h2_driver_more(&d, false, &engine_only), "a second one yields")
	testing.expect(t, d.yield)
	d.yield, engine_only = false, false
	testing.expect(t, h2_driver_more(&d, false, &engine_only))
	testing.expect(t, h2_driver_more(&d, true, &engine_only), "real progress resets the streak")
	testing.expect(t, !engine_only)
	// Output the Stream refuses: the work waits on writability, neither a
	// pass nor a yield.
	d.output_blocked = true
	testing.expect(t, !h2_driver_more(&d, false, &engine_only))
	testing.expect(t, !d.yield && !engine_only)
}

// A lazy driver's ingress (over a TLS Stream with records) is a record buffer
// taken when a read may bring octets: a worker's spare, or a new one counted
// on the records' gauge when the worker has none. Given back once its octets
// were fed, it is zeroed: the next connection to take the spare finds none
// of them.
@(test)
h2_driver_ingress_is_taken_per_read_and_given_back_zeroed :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	records: TLS_Record_Source
	stream_tls: Stream_TLS
	stream_tls.records = tls_record_source_init(&records, &pool, context.allocator)
	stream: Stream
	stream._tls = &stream_tls
	d := H2_Driver {
		stream        = &stream,
		ingress_lazy  = true,
		ingress_bytes = H2_DEFAULT_INGRESS,
	}
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved

	// No spare yet: a new buffer, counted on the gauge.
	testing.expect(t, h2_driver_ingress_take(&d))
	testing.expect_value(t, len(d.ingress), H2_DEFAULT_INGRESS)
	testing.expect_value(t, records.held, TLS_RECORD_BYTES)
	testing.expect(t, load_gauge_bytes(&gauge) >= i64(TLS_RECORD_BYTES), "counted")
	copy(d.ingress, "GET /secret")
	d.ingress_len = len("GET /secret")
	d.ingress_seen = d.ingress_len
	buffer := raw_data(d.ingress)
	h2_driver_ingress_give(&d)
	testing.expect(t, d.ingress == nil && d.ingress_len == 0, "given back")
	testing.expect_value(t, records.held, 0)
	// A peek into the given slot: the pool poisoned it and keeps its link
	// in the first octets.
	sanitizer.address_unpoison(buffer[:len("GET /secret")])
	for i in size_of(budget.Block_Link) ..< len("GET /secret") {
		testing.expectf(t, buffer[i] == 0, "byte %d not zeroed", i)
	}

	// Taken again: a record of a new unit.
	testing.expect(t, h2_driver_ingress_take(&d))
	h2_driver_ingress_give(&d)
	tls_record_source_end(&records)
}

// The response scratch starts small and grows, up to its bounds, until a
// section fits; one past the bounds is refused as before.
@(test)
h2_driver_response_fields_grow_to_their_bounds :: proc(t: ^testing.T) {
	d := H2_Driver {
		allocator  = context.allocator,
		fields_max = 40,
		names_max  = 4096,
	}
	d.fields = make([]hpack.Field, 4)
	d.names = make([]u8, 32)
	defer delete(d.fields)
	defer delete(d.names)
	headers := make([]http.Header, 30)
	defer delete(headers)
	for &h in headers {
		h = {"x-a-long-header-name", "value"}
	}
	fields, ok := h2_driver_response_fields(&d, 200, headers, -1, false)
	testing.expect(t, ok, "fits once grown")
	testing.expect_value(t, len(fields), 31)
	testing.expect(t, len(d.fields) <= d.fields_max && len(d.names) <= d.names_max, "within the bounds")

	more := make([]http.Header, 50)
	defer delete(more)
	for &h in more {
		h = {"x-a-long-header-name", "value"}
	}
	_, past := h2_driver_response_fields(&d, 200, more, -1, false)
	testing.expect(t, !past, "more fields than the bound")
	testing.expectf(t, len(d.fields) == d.fields_max, "grew to its bound: %d", len(d.fields))
}

// A finished stream that the reap list has no room for, and no memory to
// grow into, ends the connection with Out_Of_Memory: dropping it would leave
// its metadata unreaped.
@(test)
h2_driver_remember_ends_the_connection_when_the_reap_list_cannot_grow :: proc(t: ^testing.T) {
	d := H2_Driver {
		allocator = mem.Allocator{coding_test_refusing_allocator, nil},
		reap_max  = 8,
	}
	d.reap = make([]http2.Stream_Handle, 2)
	defer delete(d.reap)
	d.reap[0], d.reap[1] = {stream_id = 1}, {stream_id = 3}
	d.reap_count = 2
	h2_driver_remember(&d, {stream_id = 5})
	testing.expect(t, d.failed, "the connection ends")
	testing.expect_value(t, d.error, Error(mem.Allocator_Error.Out_Of_Memory))
	testing.expect_value(t, d.reap_count, 2)
}

// A status no section can carry is refused before the scratch grows, and a
// scratch grown for a large section settles back to its initial size.
@(test)
h2_driver_response_fields_refuse_first_and_settle_after :: proc(t: ^testing.T) {
	d := H2_Driver {
		allocator  = context.allocator,
		fields_max = 200,
		names_max  = 16384,
	}
	d.fields = make([]hpack.Field, H2_FIELDS_INITIAL)
	d.names = make([]u8, H2_NAMES_INITIAL)
	defer delete(d.fields)
	defer delete(d.names)
	headers := make([]http.Header, 150)
	defer delete(headers)
	for &h in headers {
		h = {"x-a-long-header-name-for-the-scratch", "value"}
	}

	_, refused := h2_driver_response_fields(&d, 42, headers, -1, false)
	testing.expect(t, !refused, "no section carries status 42")
	testing.expect_value(t, len(d.fields), H2_FIELDS_INITIAL)
	testing.expect_value(t, len(d.names), H2_NAMES_INITIAL)

	fields, built := h2_driver_response_fields(&d, 200, headers, -1, false)
	testing.expect(t, built)
	testing.expect_value(t, len(fields), 151)
	testing.expect(t, len(d.fields) > H2_FIELDS_KEEP && len(d.names) > H2_NAMES_KEEP, "grown")
	h2_driver_response_fields_settle(&d)
	testing.expect_value(t, len(d.fields), H2_FIELDS_INITIAL)
	testing.expect_value(t, len(d.names), H2_NAMES_INITIAL)
}

// A scheduled server (h2_server_schedule) with requests open on streams 1, 3,
// 5, ... (GET, ended), opened through its own event hook as h2_server_begin's
// driver opens them, and a peer in memory that reads nothing until the test
// drains it (h2_pool_drain). Each stream's handler answers with answer[i]
// chunks of chunk octets, or never when answer[i] is negative, and records
// why its request closed. The runtime's clock moves only when the test moves
// it (h2_sched_advance).
H2_Sched :: struct {
	r:         Runtime,
	s:         ^H2_Server,
	peer:      H2_Pool_Peer,
	wire:      [dynamic]u8,
	fields:    []hpack.Field,
	names:     []u8,
	answer:    [4]int,
	chunk:     int,
	// The handler leaves the exchange producing: the test ends it.
	open:      [4]bool,
	// The tunnel the test accepted on stream 1, and its last write's result:
	// per test, since tests run on threads of their own.
	tunnel:      H2_Tunnel,
	wrote:       int,
	write_error: Error,
	// The handler abandons the request (.Done before it closed) once it
	// answered, destroying its exchange first, as the facade does.
	abandon:   [4]bool,
	exchanges: [4]^Exchange_Body,
	ended:     [4]bool,
	reason:    [4]Error,
	// The handler keeps its closed request (.Waiting), as the contract
	// lets it.
	linger:    [4]bool,
}

h2_sched_handler :: proc(server: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result {
	f := cast(^H2_Sched)user
	heap := runtime.heap_allocator()
	i := int(request.id._handle.stream_id - 1) / 2

	// The handler API wants the connection's task, which this server has
	// none of: the request is answered as h2_respond answers it.
	st := h2_server_request(server, request.id)
	if request.closed {
		f.reason[i] = h2_server_closed(st)
		f.ended[i] = true
		if f.linger[i] {
			return .Waiting
		}
		if x := f.exchanges[i]; x != nil {
			exchange_destroy(x)
			free(x, heap)
			f.exchanges[i] = nil
		}
		return .Done
	}

	if f.abandon[i] && f.exchanges[i] != nil {
		// What is left of the exchange after destroy is the handler's: a
		// mark in its notify shows whether the server wrote to it after.
		x := f.exchanges[i]
		exchange_destroy(x)
		exchange_notify_set(x, h2_sched_abandoned, nil)
		f.ended[i] = true
		return .Done
	}

	if f.exchanges[i] != nil || f.answer[i] < 0 {
		return .Waiting
	}

	x := new(Exchange_Body, heap)
	f.exchanges[i] = x
	assert(exchange_init(x, .GET, {max_retained_bytes = 1 << 20}, heap) == nil)
	length := i64(-1) if f.open[i] else i64(f.answer[i] * f.chunk)
	assert(exchange_respond(x, {status = 200, content_length = length}) == nil)
	body := make([]u8, f.chunk, heap)
	defer delete(body, heap)
	for _ in 0 ..< f.answer[i] {
		chunk, made := owned.copy_bounded(body, f.chunk, heap)
		assert(made == nil)
		assert(exchange_submit(x, &chunk) == .Accepted)
	}
	if !f.open[i] {
		assert(exchange_finish(x) == nil)
	}
	h2_server_answer(server, st, x)
	return .Waiting
}

// The notify an abandoned exchange keeps: the server never calls or clears it.
h2_sched_abandoned :: proc(user: rawptr) {
	panic("the server notified an exchange its handler abandoned")
}

// body_chunks: the send pool's chunks, the default when zero. block: each
// request's header block, sent without END_STREAM and with extended CONNECT
// enabled; nil sends H2_ONE_GET, ended.
// first_only: only stream 1 sends block; the rest send H2_ONE_GET, ended.
h2_sched_init :: proc(
	f: ^H2_Sched,
	streams: int,
	body_chunks: int = 0,
	block: []u8 = nil,
	first_only := false,
) {
	assert(streams <= len(f.answer))
	heap := runtime.heap_allocator()
	assert(init(&f.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	s := new(H2_Server, heap)
	f.s = s
	s._self = s
	d := &s._driver
	d.runtime = &f.r
	d.allocator = heap
	d.engine_ready = true
	d.role = .Server
	limits := H2_SERVER_DEFAULT_LIMITS
	limits.streams = streams
	if body_chunks > 0 {
		limits.body_chunks = body_chunks
	}
	d.limits = limits
	d.hooks = {
		owner   = s,
		event   = h2_server_event,
		tunnel  = h2_server_tunnel_changed,
		streams = h2_server_has_streams,
		rated   = h2_server_rated,
		busy    = h2_server_busy,
		pool_admit = h2_server_pool_admit,
		pool_took = h2_server_pool_took,
	}
	d.reap = make([]http2.Stream_Handle, 2 * streams, heap)
	d.reap_max = 2 * streams
	s._config.allocator = heap
	s._config.body_timeout = time.Hour
	s._config.response_timeout = time.Hour
	s._config.response_idle_timeout = time.Hour
	s._config.body_min_rate = -1
	s._config.max_request_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	s._handler, s._user = h2_sched_handler, f
	s._requests = make([]^H2_Server_Stream, 2 * streams, heap)
	s._requests_max = 2 * streams
	assert(h2_server_reserve(s, s._requests_max, heap) == nil)
	options := http2.Engine_Options {
		max_stream_capacity = 2 * streams,
		control_frame_bytes = 256,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
		enable_connect_protocol = block != nil,
	}
	config := http2.Config {
		role                    = .Server,
		limits                  = limits,
		initial_stream_capacity = 2 * streams,
	}
	assert(http2.connection_init(&d.engine, config, options, heap) == nil)
	f.fields = make([]hpack.Field, 32, heap)
	f.names = make([]u8, 4096, heap)
	d.fields, d.names = f.fields, f.names
	h2_server_schedule(s)

	f.wire = make([dynamic]u8, heap)
	f.peer.out.allocator, f.peer.inbox.allocator = heap, heap
	append(&f.wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&f.wire, 4, 0, 0, []u8{0, 4, 0x7f, 0xff, 0xff, 0xff})
	h2_pool_frame(&f.wire, 8, 0, 0, []u8{0x7f, 0xff, 0, 0})
	get := H2_ONE_GET
	for i in 0 ..< streams {
		if block == nil || first_only && i > 0 {
			h2_pool_frame(&f.wire, 1, 5, u32(1 + 2 * i), get[:])
		} else {
			h2_pool_frame(&f.wire, 1, 4, u32(1 + 2 * i), block)
		}
	}
	at := 0
	for _ in 0 ..< 1000 {
		fed := http2.connection_feed(&d.engine, f.wire[at:], 1 << 20)
		assert(fed.error == nil)
		at += fed.consumed
		_ = h2_driver_pump(d)
		h2_pool_drain(&d.engine, &f.peer, 1 << 30)
		if at == len(f.wire) && len(h2_server_slots(s)) == streams && fed.status != .Yield {
			break
		}
	}
	assert(len(h2_server_slots(s)) == streams)
	clear(&f.peer.out)
	f.peer.parsed = 0
}

h2_sched_destroy :: proc(f: ^H2_Sched) {
	heap := runtime.heap_allocator()
	s := f.s
	for &st in s._requests {
		if st != nil {
			h2_server_free_stream(s, st)
			st = nil
		}
	}
	for x in f.exchanges {
		if x != nil {
			exchange_destroy(x)
			free(x, heap)
		}
	}
	h2_server_free_spares(s)
	delete(s._requests, heap)
	delete(s._schedule, heap)
	delete(s._driver.reap, heap)
	delete(s._driver.tunnels, heap)
	assert(http2.connection_destroy(&s._driver.engine) == nil)
	free(s, heap)
	delete(f.fields, heap)
	delete(f.names, heap)
	delete(f.wire)
	delete(f.peer.out)
	delete(f.peer.inbox)
	assert(destroy(&f.r) == nil)
}

// One pass of the resume loop's request steps, without the Stream: events,
// handlers, the output pass, handlers again, then the engine's flush, which
// cuts the DATA frames. Nothing is written: h2_pool_drain writes.
h2_sched_pass :: proc(f: ^H2_Sched) {
	s := f.s
	d := &s._driver
	_ = h2_driver_pump(d)
	_ = h2_server_run_handlers(s)
	_ = h2_server_outputs(s)
	_ = h2_server_run_handlers(s)
	flushed := http2.connection_flush(&d.engine, 1 << 20)
	assert(flushed.error == nil)
	_ = http2.connection_lifecycle(&d.engine, 1 << 20)
}

// The request on stream id, nil once released.
h2_sched_stream :: proc(f: ^H2_Sched, id: u32) -> ^H2_Server_Stream {
	for st in h2_server_slots(f.s) {
		if st != nil && st.handle.stream_id == id {
			return st
		}
	}
	return nil
}

// Moves the runtime's clock d on.
h2_sched_advance :: proc(f: ^H2_Sched, d: time.Duration) {
	f.r.started._nsec -= i64(d)
}

// A response whose frames wait for the peer to read is not visited again
// until a write takes them: the passes in between, however many, visit
// nothing. The write's frames leaving the queue put it back on the ready
// list (the engine's output watch), and that visit ends the request.
@(test)
h2_server_visits_a_stream_waiting_for_a_write_only_after_it :: proc(t: ^testing.T) {
	f: H2_Sched
	f.answer[0], f.chunk = 1, 2
	h2_sched_init(&f, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	st := h2_sched_stream(&f, 1)

	// The handler answers and the response is queued whole; the flush cuts
	// its DATA frame, which the next pass looks at.
	h2_sched_pass(&f)
	h2_sched_pass(&f)
	testing.expect(t, st.final_sent && !st.request.closed, "the response is queued, unwritten")
	testing.expect(t, !st.ready, "the waiting stream left the ready list")
	visits := s._visits

	for _ in 0 ..< 8 {
		h2_sched_pass(&f)
	}
	testing.expectf(
		t,
		s._visits == visits,
		"%d visits while nothing was written",
		s._visits - visits,
	)

	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	testing.expect(t, st.ready, "the write put the stream back on the ready list")
	h2_sched_pass(&f)
	testing.expect_value(t, s._visits, visits + 1)
	testing.expect(t, f.ended[0], "the request ended once its response was written")
	testing.expect_value(t, f.reason[0], Error(.Handle_Closed))
}

// A request whose handler never answers is off the ready list, its
// response_timeout in the deadline heap, and no pass visits it; once the
// deadline passes, the heap puts it back, the pass judges it, the next pass
// judges it once more (input before timers) and resets it.
@(test)
h2_server_fires_the_deadline_of_a_stream_off_the_ready_list :: proc(t: ^testing.T) {
	f: H2_Sched
	f.answer[0] = -1
	h2_sched_init(&f, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	s._config.response_timeout = time.Second
	st := h2_sched_stream(&f, 1)
	st.deadline = h2_server_stream_deadline(s, st)
	h2_sched_pass(&f)
	testing.expect(
		t,
		!st.ready && st.due_at != 0,
		"the waiting request is in the deadline heap alone",
	)
	testing.expect_value(t, h2_server_next_deadline(s), st.deadline)
	visits := s._visits
	for _ in 0 ..< 4 {
		h2_sched_pass(&f)
	}
	testing.expect_value(t, s._visits, visits)

	h2_sched_advance(&f, 2 * time.Second)
	h2_sched_pass(&f)
	testing.expect(t, !st.request.closed && st.ready, "judged once more on the next pass")
	h2_sched_pass(&f)
	testing.expect(t, f.ended[0], "the request was not reset after its deadline")
	testing.expect_value(t, f.reason[0], Error(.Deadline_Exceeded))
}

// Marking a request with an entry in the deadline heap leaves the entry where
// it is, as h2o leaves a timer linked: the visit files it again in place, and
// an entry that comes due while its request is on the ready list only ends,
// the request on the list once.
@(test)
h2_server_ready_keeps_the_deadline_entry :: proc(t: ^testing.T) {
	f: H2_Sched
	f.answer[0] = -1
	h2_sched_init(&f, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	s._config.response_timeout = time.Second
	st := h2_sched_stream(&f, 1)
	st.deadline = h2_server_stream_deadline(s, st)
	h2_sched_pass(&f)
	testing.expect(t, !st.ready && st.due_at == 1, "the waiting request is in the deadline heap")
	due := st.due

	h2_server_ready(st)
	testing.expect(t, st.ready, "on the ready list")
	testing.expect_value(t, st.due_at, 1)
	testing.expect_value(t, s._due_count, 1)
	testing.expect_value(t, st.due, due)

	h2_server_unready(s, st)
	st.deadline.at += i64(time.Second)
	h2_server_due_file(s, st)
	testing.expect_value(t, st.due_at, 1)
	testing.expect_value(t, s._due_count, 1)
	testing.expect_value(t, st.due, st.deadline)

	h2_server_ready(st)
	count := s._ready_count
	h2_sched_advance(&f, 3 * time.Second)
	h2_server_due_take(s)
	testing.expect_value(t, st.due_at, 0)
	testing.expect_value(t, s._due_count, 0)
	testing.expect_value(t, s._ready_count, count)
}

// A request's stream goes to the reap list once, when the request closes:
// its release does not search the list for it again, nor put it back once
// the engine reaped it.
@(test)
h2_server_release_does_not_remember_a_closed_stream_again :: proc(t: ^testing.T) {
	f: H2_Sched
	f.answer[0] = -1
	h2_sched_init(&f, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	d := &s._driver
	st := h2_sched_stream(&f, 1)
	h2_server_close(s, st, true)
	testing.expect(t, st.remembered, "remembered at the close")
	testing.expect_value(t, d.reap_count, 1)
	testing.expect_value(t, d.reap[0], st.handle)

	d.reap_count = 0
	h2_server_release(s, st)
	testing.expect_value(t, d.reap_count, 0)
}

// A request id names its slot and its stream: once the request is released
// and another takes the slot, the old id finds nothing (.Not_Initialized
// from the handler API), so a stale id never acts on the later request. An
// id whose slot lies outside the requests, or that names no stream, finds
// nothing either.
@(test)
h2_server_request_refuses_a_stale_id :: proc(t: ^testing.T) {
	_, error, flag := run_on_task(t, proc(p: ^Wait_Probe) {
		s := new(H2_Server)
		defer h2_test_server_free(s, context.allocator)
		s._self = s
		s._driver.task = &p.task
		s._driver.allocator = context.allocator
		slots: [2]^H2_Server_Stream
		s._requests = slots[:]
		a := new(H2_Server_Stream)
		a.server = s
		a.handle = {owner_id = 1, slot = 0, generation = 1, stream_id = 1}
		a.request.id = {_handle = a.handle, _slot = 0}
		s._requests[0] = a
		s._high = 1
		old := a.request.id
		found := h2_server_request(s, old) == a

		h2_server_release(s, a)
		b := new(H2_Server_Stream)
		defer free(b)
		b.server = s
		b.handle = {owner_id = 1, slot = 0, generation = 2, stream_id = 3}
		b.request.id = {_handle = b.handle, _slot = 0}
		s._requests[0] = b
		s._high = 1

		stale := h2_server_request(s, old) == nil
		_, p.error = h2_server_stream(s, old)
		current := h2_server_request(s, b.request.id) == b
		outside := h2_server_request(s, {_handle = b.handle, _slot = 2}) == nil
		negative := h2_server_request(s, {_handle = b.handle, _slot = -1}) == nil
		no_stream := h2_server_request(s, {_slot = 0}) == nil
		p.flag = found && stale && current && outside && negative && no_stream
		s._requests[0] = nil
	})
	testing.expect_value(t, error, .Not_Initialized)
	testing.expect(t, flag, "only the request the id names is found")
}

// A stream the reap list cannot take when its request closes (the list at
// reap_max) is not taken as remembered: the request's release tries again,
// so the stream is still reaped.
@(test)
h2_server_release_remembers_a_stream_the_full_list_dropped :: proc(t: ^testing.T) {
	f: H2_Sched
	f.answer[0] = -1
	h2_sched_init(&f, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	d := &s._driver
	st := h2_sched_stream(&f, 1)
	for i in 0 ..< d.reap_max {
		d.reap[i] = {owner_id = 9, slot = u32(i), generation = 1, stream_id = u32(101 + 2 * i)}
	}
	d.reap_count = d.reap_max
	h2_server_close(s, st, true)
	testing.expect(t, !st.remembered, "the full list did not take it")

	d.reap_count = 0
	handle := st.handle
	h2_server_release(s, st)
	testing.expect_value(t, d.reap_count, 1)
	testing.expect_value(t, d.reap[0], handle)
}

// A handler may keep a request the client reset (.Waiting). Its stream is
// reaped meanwhile, and the engine gives its slot to the next stream; the
// request is still found by its id, which names its slot in the server, and
// it fails with .Peer_Reset, not .Not_Initialized. Looked up by the engine
// slot, the next stream took its place (3300744c).
@(test)
h2_server_keeps_a_lingering_request_when_its_engine_slot_is_reused :: proc(t: ^testing.T) {
	f: H2_Sched
	f.answer[0] = -1
	f.linger[0] = true
	h2_sched_init(&f, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	d := &s._driver
	a := h2_sched_stream(&f, 1)
	assert(a != nil)
	id := a.request.id
	h2_sched_pass(&f)

	heap := runtime.heap_allocator()
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	// RST_STREAM(1, CANCEL).
	h2_pool_frame(&wire, 3, 0, 1, []u8{0, 0, 0, 8})
	fed := http2.connection_feed(&d.engine, wire[:], 1 << 20)
	assert(fed.error == nil && fed.consumed == len(wire))
	for _ in 0 ..< 4 {
		h2_sched_pass(&f)
		_ = h2_driver_reap(d)
	}
	testing.expect(t, a.request.closed, "the reset closed the request")
	testing.expect(t, f.ended[0], "its handler saw it closed")
	testing.expect_value(t, d.reap_count, 0)

	clear(&wire)
	get := H2_ONE_GET
	h2_pool_frame(&wire, 1, 5, 3, get[:])
	fed = http2.connection_feed(&d.engine, wire[:], 1 << 20)
	assert(fed.error == nil && fed.consumed == len(wire))
	h2_sched_pass(&f)
	b := h2_sched_stream(&f, 3)
	testing.expect(t, b != nil, "the next request opened")
	if b != nil {
		testing.expect_value(t, b.handle.slot, a.handle.slot)
	}

	testing.expect(t, h2_server_request(s, id) == a, "the lingering request is found by its id")
	testing.expect_value(t, h2_server_closed(a), Error(.Peer_Reset))
	h2_sched_pass(&f)
	testing.expect(t, h2_server_request(s, id) == a, "and after another pass")
}

// An extended CONNECT whose handler accepts the tunnel only after an output
// pass measured its body's rate (body_min_rate) leaves no rate tick, rate
// account or deadline heap entry behind:
// a tunnel has no deadline of its own, so the connection has nothing of it
// to wake for, now or once that tick would have passed.
@(test)
h2_server_tunnel_accept_drops_the_body_rate_tick :: proc(t: ^testing.T) {
	// :method CONNECT, :scheme https, :path /, :authority a, :protocol
	// websocket; END_HEADERS alone.
	block := [?]u8{
		0x02, 7, 'C', 'O', 'N', 'N', 'E', 'C', 'T', 0x87, 0x84, 0x41, 0x01, 'a',
		0x00, 9, ':', 'p', 'r', 'o', 't', 'o', 'c', 'o', 'l',
		9, 'w', 'e', 'b', 's', 'o', 'c', 'k', 'e', 't',
	}
	f: H2_Sched
	f.answer[0] = -1
	h2_sched_init(&f, 1, 0, block[:])
	defer h2_sched_destroy(&f)
	s := f.s
	s._config.body_min_rate = 500
	s._config.body_rate_grace = 20 * time.Second
	s._driver.tunnels_max = 2
	st := h2_sched_stream(&f, 1)
	testing.expect_value(t, st.request.protocol, "websocket")
	h2_sched_pass(&f)
	testing.expect(t, st.rate_check != {}, "the open body's rate is measured")

	// The handler API checks the connection's task.
	task: Task
	s._driver.task = &task
	previous := rt._current_task
	rt._current_task = &task
	tunnel: H2_Tunnel
	accepted := h2_tunnel_accept(s, st.request.id, 200, nil, &tunnel)
	rt._current_task = previous
	s._driver.task = nil
	testing.expect_value(t, accepted, nil)
	testing.expect_value(t, st.rate_check, Deadline{})
	// The tunnel may write a frame, unless streams wait for a send pool
	// chunk, which its frame would take ahead of them.
	testing.expect_value(t, h2_tunnel_room(tunnel._state), s._driver.limits.frame_payload_bytes)
	s._pool_count = 1
	testing.expect_value(t, h2_tunnel_room(tunnel._state), 0)
	s._pool_count = 0
	// No account is ticked for it, and the heap holds nothing of it.
	testing.expect(t, !st.rate_begun, "the tunnel's body rate account is still begun")
	testing.expect_value(t, s._rated, 0)
	testing.expect_value(t, st.due_at, 0)

	h2_sched_pass(&f)
	testing.expect_value(t, h2_server_next_deadline(s), Deadline{})
	h2_sched_advance(&f, 2 * time.Second)
	h2_sched_pass(&f)
	testing.expect_value(t, h2_server_next_deadline(s), Deadline{})
}

// A send pool of one chunk, stream 1 answering with two chunks and stream 3
// with one, their heads written. Stream 1's first DATA takes the pool's chunk
// and stream 3 is refused: stream 3 waits at the head of the pool waiters,
// off the ready list, and stream 1, whose second chunk comes after it, waits
// behind it, so the chunk the peer's read gives back goes to stream 3's
// first DATA frame, not to stream 1's second.
@(test)
h2_server_keeps_a_refused_stream_at_the_head :: proc(t: ^testing.T) {
	CHUNK :: 16384
	f: H2_Sched
	f.answer[0], f.answer[1], f.chunk = 2, 1, CHUNK
	h2_sched_init(&f, 2, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	first, second := h2_sched_stream(&f, 1), h2_sched_stream(&f, 3)
	h2_sched_pass(&f)
	testing.expect(t, first.head_sent && second.head_sent, "both heads were queued")
	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)

	h2_sched_pass(&f)
	testing.expect(t, first.sent == CHUNK && second.sent == 0, "stream 1 holds the pool's chunk")
	testing.expect(
		t,
		s._pool_head == second && !second.ready,
		"the refused stream leads the pool waiters",
	)
	h2_sched_pass(&f)
	testing.expect(
		t,
		s._pool_head == second && !second.ready,
		"the refused stream still leads the pool waiters",
	)

	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	h2_sched_pass(&f)
	testing.expectf(t, second.sent == CHUNK, "stream 3 sent %d octets", second.sent)
	testing.expectf(
		t,
		first.sent == CHUNK,
		"stream 1 sent %d octets before stream 3's first",
		first.sent,
	)
}

// Calls proc with the server's task current, as the handler API wants.
h2_sched_on_task :: proc(f: ^H2_Sched, call: proc(f: ^H2_Sched)) {
	task: Task
	f.s._driver.task = &task
	previous := rt._current_task
	rt._current_task = &task
	call(f)
	rt._current_task = previous
	f.s._driver.task = nil
}

// A POST whose body never comes, the server's body rate rule off: the rule
// turned on for it by a call outside its own handler (another stream's, say)
// puts it on the ready list, and its client, which sends nothing, is cut
// once the grace has passed. Left off the list, the rule would never be
// ticked.
@(test)
h2_server_body_min_rate_from_outside_its_handler_measures_the_body :: proc(t: ^testing.T) {
	// :method POST, :scheme https, :path /, :authority a; END_HEADERS alone.
	block := [6]u8{0x83, 0x87, 0x84, 0x41, 0x01, 'a'}
	f: H2_Sched
	f.answer[0] = -1
	h2_sched_init(&f, 1, 0, block[:])
	defer h2_sched_destroy(&f)
	s := f.s
	s._config.body_rate_grace = time.Second
	st := h2_sched_stream(&f, 1)
	for _ in 0 ..< 3 {
		h2_sched_pass(&f)
	}
	testing.expect(t, !st.ready, "the quiet request left the ready list")

	h2_sched_on_task(&f, proc(f: ^H2_Sched) {
		st := h2_sched_stream(f, 1)
		assert(h2_request_body_min_rate(f.s, st.request.id, 500) == nil)
	})
	for _ in 0 ..< 8 {
		h2_sched_pass(&f)
		if f.ended[0] {
			break
		}
		h2_sched_advance(&f, time.Second)
	}
	testing.expect(t, f.ended[0], "the body that never came was not cut")
	testing.expect_value(t, f.reason[0], Error(.Deadline_Exceeded))
}

// A send pool of one chunk: stream 1 holds it and stream 3 is refused.
// Streams 5 and 7, whose handlers never answer, join the ready list on an
// event (a mark) and are visited behind the refusal with nothing to send.
// The refusal keeps on the list only the streams it held back from a step:
// 5 and 7 leave it, so the passes that wait for the pool's chunk visit the
// two that wait for it, not every stream that ever came behind it.
@(test)
h2_server_refusal_keeps_only_held_back_streams :: proc(t: ^testing.T) {
	CHUNK :: 16384
	f: H2_Sched
	f.answer = {2, 1, -1, -1}
	f.chunk = CHUNK
	h2_sched_init(&f, 4, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	first, second := h2_sched_stream(&f, 1), h2_sched_stream(&f, 3)
	quiet := [2]^H2_Server_Stream{h2_sched_stream(&f, 5), h2_sched_stream(&f, 7)}
	h2_sched_pass(&f)
	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	h2_sched_pass(&f)
	testing.expect(t, first.sent == CHUNK && second.sent == 0, "stream 1 holds the pool's chunk")
	testing.expect(t, s._pool_head == second, "the refused stream leads the pool waiters")
	for st in quiet {
		h2_server_mark(st)
	}
	h2_sched_pass(&f)
	for st in quiet {
		testing.expectf(
			t,
			!st.ready,
			"stream %d, which has nothing to send, stayed on the ready list",
			st.handle.stream_id,
		)
	}

	visits := s._visits
	for _ in 0 ..< 4 {
		h2_sched_pass(&f)
	}
	testing.expectf(
		t,
		s._visits - visits <= 4 * 2,
		"%d visits in 4 passes waiting for the pool",
		s._visits - visits,
	)
}

// A response whose handler left its exchange producing and went quiet is
// off the ready list once its first chunk went out. A chunk and the end fed
// to that exchange from outside its handler (another stream's handler, a
// tunnel step) put the request back on the list at once, through the
// exchange's notify, with no scan of the requests, and the next pass sends
// them.
@(test)
h2_server_exchange_fed_from_outside_its_handler_readies_the_request :: proc(t: ^testing.T) {
	f: H2_Sched
	f.answer[0], f.chunk, f.open[0] = 1, 2, true
	h2_sched_init(&f, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	st := h2_sched_stream(&f, 1)
	for _ in 0 ..< 3 {
		h2_sched_pass(&f)
		h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	}
	testing.expect(
		t,
		st.head_sent && st.sent == 2 && !st.ready,
		"the first chunk went out and the request went quiet",
	)

	x := f.exchanges[0]
	heap := runtime.heap_allocator()
	body := [3]u8{'a', 'b', 'c'}
	chunk, made := owned.copy_bounded(body[:], len(body), heap)
	assert(made == nil)
	assert(exchange_submit(x, &chunk) == .Accepted)
	testing.expect(t, st.ready, "the fed exchange did not put the request on the ready list")
	assert(exchange_finish(x) == nil)
	h2_sched_pass(&f)
	testing.expect(t, st.sent == 5 && st.final_sent, "the fed chunk and the end were not sent")
}

// A handler that abandons its request (returns .Done before it closed) once
// it answered may destroy and free its exchange first, as the facade does
// for response_bytes. The server then forgets the exchange without touching
// it: the request is reset and released, and the memory the exchange was in
// is never written. Writing to it would be a use after free.
@(test)
h2_server_forgets_an_abandoned_exchange_untouched :: proc(t: ^testing.T) {
	f: H2_Sched
	f.answer[0], f.chunk, f.open[0], f.abandon[0] = 1, 2, true, true
	h2_sched_init(&f, 1)
	defer h2_sched_destroy(&f)
	for _ in 0 ..< 4 {
		h2_sched_pass(&f)
		if f.ended[0] {
			break
		}
		h2_server_mark(h2_sched_stream(&f, 1))
	}
	testing.expect(t, f.ended[0], "the handler did not abandon the request")
	testing.expect(t, h2_sched_stream(&f, 1) == nil, "the abandoned request was not released")
	// The handler keeps the destroyed exchange's memory (h2_sched_destroy
	// frees it), so what the server did to it shows.
	x := f.exchanges[0]
	testing.expect(
		t,
		x != nil && x._notify == h2_sched_abandoned,
		"the server wrote to the abandoned exchange",
	)
}

// A send pool of one chunk and four streams with a chunk each to send (stream
// 1 two): stream 1 takes the chunk and the other three wait for it. While the
// peer reads nothing, the passes visit no stream: a stream waiting for a pool
// chunk costs nothing until one is free. Each read frees the one chunk, which
// goes to the stream that waited longest: streams 3, 5 and 7 get their first
// DATA frame in the order they were refused, all before stream 1's second.
@(test)
h2_server_pool_waiters_cost_nothing_and_go_in_order :: proc(t: ^testing.T) {
	CHUNK :: 16384
	f: H2_Sched
	f.answer = {2, 1, 1, 1}
	f.chunk = CHUNK
	h2_sched_init(&f, 4, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	streams := [4]^H2_Server_Stream{
		h2_sched_stream(&f, 1),
		h2_sched_stream(&f, 3),
		h2_sched_stream(&f, 5),
		h2_sched_stream(&f, 7),
	}
	h2_sched_pass(&f)
	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	h2_sched_pass(&f)
	h2_sched_pass(&f)
	testing.expect(t, streams[0].sent == CHUNK, "stream 1 took the pool's chunk")
	visits := s._visits
	for _ in 0 ..< 8 {
		h2_sched_pass(&f)
	}
	testing.expectf(
		t,
		s._visits == visits,
		"%d visits in 8 passes while the pool stayed full",
		s._visits - visits,
	)

	order: [dynamic]u32
	defer delete(order)
	for _ in 0 ..< 16 {
		h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
		before: [4]i64
		for st, i in streams {
			before[i] = st.sent
		}
		h2_sched_pass(&f)
		for st, i in streams {
			if st.sent > before[i] {
				append(&order, st.handle.stream_id)
			}
		}
		if len(order) >= 4 {
			break
		}
	}
	testing.expectf(
		t,
		len(order) >= 4 && order[0] == 3 && order[1] == 5 && order[2] == 7 && order[3] == 1,
		"the chunks went to streams %v",
		order[:],
	)
}

// Writes everything the engine has queued but its last octet: the frame at
// the tail of the queue stays queued, the frames before it leave.
h2_test_write_all_but_one :: proc(c: ^http2.Connection) {
	parts: [64][]u8
	token, count := http2.connection_output_gather(c, parts[:])
	assert(count > 0 && count < len(parts))
	lent := 0
	for part in parts[:count] {
		lent += len(part)
	}
	assert(http2.connection_output_advance(c, token, lent - 1) == nil)
}

// A send pool of three chunks and two streams. Stream 1 answers with one
// chunk and keeps its response open; the chunk's DATA frame holds a chunk of
// the pool. Stream 3 is answered after it, and its head queued behind that
// frame. With a chunk held and two streams active, the pool's lookahead (a
// chunk for every active stream and one more) holds stream 3's first chunk
// back, though the pool has two chunks free. A write then takes everything
// but stream 3's head: stream 1's chunk comes back, which lifts the
// lookahead while stream 3's own frame is still queued. Held back by the
// lookahead alone, stream 3 is no pool waiter: it waits for its queued
// head's write, which the engine's watch reports, and its body then goes out
// whole. The stranding check after each pass holds throughout.
@(test)
h2_server_lookahead_lifted_by_another_stream_strands_nothing :: proc(t: ^testing.T) {
	CHUNK :: 16384
	f: H2_Sched
	f.answer = {1, -1, 0, 0}
	f.chunk, f.open[0] = CHUNK, true
	h2_sched_init(&f, 2, 3)
	defer h2_sched_destroy(&f)
	s := f.s
	first, second := h2_sched_stream(&f, 1), h2_sched_stream(&f, 3)
	h2_sched_pass(&f)
	testing.expect(t, first.sent == CHUNK, "stream 1's chunk was queued")

	heap := runtime.heap_allocator()
	x := new(Exchange_Body, heap)
	f.exchanges[1] = x
	assert(exchange_init(x, .GET, {max_retained_bytes = 1 << 20}, heap) == nil)
	assert(exchange_respond(x, {status = 200, content_length = 2 * CHUNK}) == nil)
	body := make([]u8, CHUNK, heap)
	defer delete(body, heap)
	for _ in 0 ..< 2 {
		chunk, made := owned.copy_bounded(body, CHUNK, heap)
		assert(made == nil)
		assert(exchange_submit(x, &chunk) == .Accepted)
	}
	assert(exchange_finish(x) == nil)
	h2_server_answer(s, second, x)
	for _ in 0 ..< 3 {
		h2_sched_pass(&f)
	}
	testing.expect(t, second.head_sent && second.sent == 0, "stream 3's body is held back")
	testing.expect(
		t,
		!second.pool_wait,
		"held back by the lookahead alone, stream 3 waits for the pool",
	)

	h2_test_write_all_but_one(&s._driver.engine)
	for _ in 0 ..< 3 {
		h2_sched_pass(&f)
	}
	for _ in 0 ..< 16 {
		if second.final_sent {
			break
		}
		h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
		h2_sched_pass(&f)
	}
	testing.expect(
		t,
		second.final_sent && second.sent == 2 * CHUNK,
		"stream 3's body did not go out whole",
	)
}

// Pool waiters keep the order they first waited in: a waiter woken for a
// free chunk and refused again goes back ahead of every later waiter, and
// several woken ones refused again go back in their own order, not reversed.
@(test)
h2_server_pool_waiters_keep_their_order_when_refused_again :: proc(t: ^testing.T) {
	s := new(H2_Server)
	defer free(s)
	records: [4]H2_Server_Stream
	for &st in records {
		st.server = s
	}
	for &st in records {
		h2_server_pool_park(s, &st)
	}
	order :: proc(s: ^H2_Server, records: []H2_Server_Stream) -> [4]int {
		out: [4]int
		i := 0
		for at := s._pool_head; at != nil && i < len(out); at = at.pool_next {
			out[i] = int((uintptr(at) - uintptr(&records[0])) / size_of(H2_Server_Stream))
			i += 1
		}
		return out
	}
	testing.expect_value(t, order(s, records[:]), [4]int{0, 1, 2, 3})

	// The first three are woken; the pool refuses them again, in the order
	// they are visited.
	for i in 0 ..< 3 {
		st := &records[i]
		h2_server_pool_leave(s, st)
		st.pool_woken = true
		s._pool_woken += 1
	}
	for i in 0 ..< 3 {
		h2_server_pool_park(s, &records[i])
	}
	testing.expect_value(t, order(s, records[:]), [4]int{0, 1, 2, 3})
	testing.expect_value(t, s._pool_count, 4)
	for &st in records {
		h2_server_pool_leave(s, &st)
	}
	testing.expect_value(t, s._pool_count, 0)
}

// A send pool of two chunks and three streams, their heads written. Streams
// 1 and 3 each take a chunk for the first of their two, which fills the pool;
// their DATA frames queued, both are then held back by the pool's lookahead
// alone (a chunk for every active stream and one more). Stream 5's handler
// then gives its open response a chunk, which waits for the pool. A write
// that takes stream 1's frame alone frees one chunk: it goes to stream 5, the
// one waiter that can use it. Held back by the lookahead, streams 1 and 3 are
// no pool waiters and take no wake ahead of it.
@(test)
h2_server_lookahead_held_stream_takes_no_wake_from_a_chunk_waiter :: proc(t: ^testing.T) {
	CHUNK :: 16384
	f: H2_Sched
	f.answer = {2, 2, 0, 0}
	f.chunk, f.open[2] = CHUNK, true
	h2_sched_init(&f, 3, 2)
	defer h2_sched_destroy(&f)
	s := f.s
	first, second := h2_sched_stream(&f, 1), h2_sched_stream(&f, 3)
	third := h2_sched_stream(&f, 5)
	h2_sched_pass(&f)
	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	h2_sched_pass(&f)
	h2_sched_pass(&f)
	testing.expect(t, third.head_sent, "stream 5's head was written")
	testing.expect(
		t,
		first.sent == CHUNK && second.sent == CHUNK,
		"the pool's two chunks are taken",
	)
	testing.expect(
		t,
		!first.pool_wait && !second.pool_wait,
		"a lookahead-held stream waits for the pool",
	)

	heap := runtime.heap_allocator()
	body := make([]u8, CHUNK, heap)
	defer delete(body, heap)
	chunk, made := owned.copy_bounded(body, CHUNK, heap)
	assert(made == nil)
	assert(exchange_submit(f.exchanges[2], &chunk) == .Accepted)
	h2_sched_pass(&f)
	testing.expect(t, third.sent == 0 && third.pool_wait, "stream 5 waits for a chunk")

	// Stream 1's DATA frame alone, the first queued: one chunk comes back.
	h2_pool_drain(&s._driver.engine, &f.peer, http2.FRAME_HEADER_SIZE + CHUNK)
	h2_sched_pass(&f)
	testing.expectf(
		t,
		third.sent == CHUNK,
		"the freed chunk did not go to stream 5 (sent %d)",
		third.sent,
	)
}

// A send pool of one chunk, a tunnel on stream 1 and requests on streams 3,
// 5 and 7. Stream 3 takes the chunk and wants two more, so it comes back as a
// waiter after each; streams 5 and 7 wait for it; then the tunnel's write is
// refused, and the tunnel waits behind them, ahead of stream 3's next turn.
// Requests and tunnels share one queue: as the peer reads, the chunks go to
// streams 5 and 7, then to the tunnel, then to stream 3, in the order they
// first waited. Response demand that keeps the queue full does not starve
// the tunnel.
@(test)
h2_server_tunnel_takes_its_turn_among_pool_waiters :: proc(t: ^testing.T) {
	CHUNK :: 16384
	// :method CONNECT, :scheme https, :path /, :authority a, :protocol
	// websocket; END_HEADERS alone.
	block := [?]u8{
		0x02, 7, 'C', 'O', 'N', 'N', 'E', 'C', 'T', 0x87, 0x84, 0x41, 0x01, 'a',
		0x00, 9, ':', 'p', 'r', 'o', 't', 'o', 'c', 'o', 'l',
		9, 'w', 'e', 'b', 's', 'o', 'c', 'k', 'e', 't',
	}
	f: H2_Sched
	f.answer = {-1, 3, 0, 0}
	f.chunk, f.open[2], f.open[3] = CHUNK, true, true
	h2_sched_init(&f, 4, 1, block[:], first_only = true)
	defer h2_sched_destroy(&f)
	s := f.s
	s._driver.tunnels_max = 2
	streams := [4]^H2_Server_Stream{
		h2_sched_stream(&f, 1),
		h2_sched_stream(&f, 3),
		h2_sched_stream(&f, 5),
		h2_sched_stream(&f, 7),
	}

	// The tunnel accepted and every head written; stream 3 holds the chunk.
	h2_sched_on_task(&f, proc(f: ^H2_Sched) {
		st := h2_sched_stream(f, 1)
		assert(h2_tunnel_accept(f.s, st.request.id, 200, nil, &f.tunnel) == nil)
	})
	tunnel := &f.tunnel
	h2_sched_pass(&f)
	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	h2_sched_pass(&f)
	testing.expect(t, streams[1].sent == CHUNK, "stream 3 took the pool's chunk")

	// Streams 5 and 7 get a chunk to send, and wait; then the tunnel writes.
	heap := runtime.heap_allocator()
	body := make([]u8, CHUNK, heap)
	defer delete(body, heap)
	for i in 2 ..< 4 {
		chunk, made := owned.copy_bounded(body, CHUNK, heap)
		assert(made == nil)
		assert(exchange_submit(f.exchanges[i], &chunk) == .Accepted)
		h2_sched_pass(&f)
		testing.expectf(t, streams[i].pool_wait, "stream %d waits", streams[i].handle.stream_id)
	}
	write :: proc(f: ^H2_Sched) {
		data := [4]u8{'t', 'u', 'n', 'l'}
		f.wrote, f.write_error = h2_tunnel_write(&f.tunnel, data[:])
	}
	h2_sched_on_task(&f, write)
	testing.expect_value(t, f.write_error, Error(.Pending))
	testing.expect(t, streams[0].pool_wait, "the refused tunnel waits its turn")

	// The peer reads one frame at a time; record who takes each chunk.
	order: [dynamic]u32
	defer delete(order)
	tunneled := false
	for _ in 0 ..< 24 {
		before: [4]i64
		for st, i in streams {
			before[i] = st.sent
		}
		h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
		h2_sched_pass(&f)
		for st, i in streams {
			if st.sent > before[i] {
				append(&order, st.handle.stream_id)
			}
		}
		if !tunneled && h2_tunnel_room(tunnel._state) > 0 {
			h2_sched_on_task(&f, write)
			if f.write_error == nil && f.wrote > 0 {
				tunneled = true
				append(&order, 1)
			}
		}
		if len(order) >= 5 {
			break
		}
	}
	want := [5]u32{5, 7, 1, 3, 3}
	same := len(order) >= len(want)
	for id, i in want {
		same = same && order[i] == id
	}
	testing.expectf(t, same, "the chunks went to streams %v", order[:])
}

// :method CONNECT, :scheme https, :path /, :authority a, :protocol
// websocket; END_HEADERS alone.
H2_CONNECT_WEBSOCKET :: [?]u8{
	0x02, 7, 'C', 'O', 'N', 'N', 'E', 'C', 'T', 0x87, 0x84, 0x41, 0x01, 'a',
	0x00, 9, ':', 'p', 'r', 'o', 't', 'o', 'c', 'o', 'l',
	9, 'w', 'e', 'b', 's', 'o', 'c', 'k', 'e', 't',
}

// A tunnel on stream 1 and requests on the streams after it, every head
// written; the handlers of streams 3, 5 and 7 answer with an open response
// and send what the test submits. The send pool holds body_chunks; the
// tunnel is f.tunnel.
h2_tunnel_sched_init :: proc(f: ^H2_Sched, streams, body_chunks: int) {
	block := H2_CONNECT_WEBSOCKET
	f.answer = {-1, 0, 0, 0}
	f.chunk = 16384
	f.open = {false, true, true, true}
	h2_sched_init(f, streams, body_chunks, block[:], first_only = true)
	f.s._driver.tunnels_max = 2
	h2_sched_on_task(f, proc(f: ^H2_Sched) {
		st := h2_sched_stream(f, 1)
		assert(h2_tunnel_accept(f.s, st.request.id, 200, nil, &f.tunnel) == nil)
	})
	h2_sched_pass(f)
	h2_pool_drain(&f.s._driver.engine, &f.peer, 1 << 30)
	h2_sched_pass(f)
}

// Submits one chunk of f.chunk octets to stream index i's open response.
h2_sched_submit :: proc(f: ^H2_Sched, i: int) {
	heap := runtime.heap_allocator()
	body := make([]u8, f.chunk, heap)
	defer delete(body, heap)
	chunk, made := owned.copy_bounded(body, f.chunk, heap)
	assert(made == nil)
	assert(exchange_submit(f.exchanges[i], &chunk) == .Accepted)
}

// One write of four octets to the test's tunnel on the server's task.
h2_tunnel_try :: proc(f: ^H2_Sched) -> (int, Error) {
	h2_sched_on_task(f, proc(f: ^H2_Sched) {
		data := [4]u8{'t', 'u', 'n', 'l'}
		f.wrote, f.write_error = h2_tunnel_write(&f.tunnel, data[:])
	})
	return f.wrote, f.write_error
}

// A tunnel woken for a free chunk that writes nothing in its turn lets the
// turn go at the next pass: the woken count falls back to zero and the
// chunk goes to the next waiter. Kept, the turn would hold the barrier up and
// every later write on the connection would wait for a chunk no one takes.
@(test)
h2_server_a_woken_tunnel_that_writes_nothing_lets_its_turn_go :: proc(t: ^testing.T) {
	f: H2_Sched
	h2_tunnel_sched_init(&f, 3, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	holder, waiter := h2_sched_stream(&f, 3), h2_sched_stream(&f, 5)
	tunnel_stream := h2_sched_stream(&f, 1)
	h2_sched_submit(&f, 1)
	h2_sched_pass(&f)
	testing.expect(t, holder.sent == 16384, "stream 3 took the pool's chunk")
	_, refused := h2_tunnel_try(&f)
	testing.expect_value(t, refused, Error(.Pending))
	h2_sched_submit(&f, 2)
	h2_sched_pass(&f)
	testing.expect(t, tunnel_stream.pool_wait && waiter.pool_wait, "the tunnel, then stream 5, wait")

	// The chunk comes back: the tunnel's turn, which it does not use.
	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	h2_sched_pass(&f)
	testing.expect(t, tunnel_stream.pool_woken && waiter.sent == 0, "the tunnel's turn came first")
	h2_sched_pass(&f)
	testing.expect_value(t, s._pool_woken, 0)
	testing.expectf(t, waiter.sent == 16384, "stream 5 did not get the chunk (sent %d)", waiter.sent)
}

// A chunk an end-of-pass wake promised to a waiter is not the tunnel's.
// Streams 5 and 7 wait for the pool's one chunk, which stream 3 holds;
// stream 5's handler then cancels its response. When the chunk comes back,
// the pass wakes stream 5, whose visit resets it without taking the chunk,
// and the wake at the pass's end wakes stream 7: no waiter is left, one is
// woken. A tunnel's write after that pass's output, as its tunnel step
// writes, waits for its turn, and stream 7 sends.
@(test)
h2_server_a_tunnel_takes_no_chunk_promised_to_a_woken_waiter :: proc(t: ^testing.T) {
	f: H2_Sched
	h2_tunnel_sched_init(&f, 4, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	holder := h2_sched_stream(&f, 3)
	cancelled, waiter := h2_sched_stream(&f, 5), h2_sched_stream(&f, 7)
	for i in 1 ..< 4 {
		h2_sched_submit(&f, i)
	}
	h2_sched_pass(&f)
	testing.expect(t, holder.sent == 16384, "stream 3 took the pool's chunk")
	testing.expect(t, cancelled.pool_wait && waiter.pool_wait, "streams 5 and 7 wait")

	assert(exchange_cancel(f.exchanges[2]))
	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	h2_sched_pass(&f)
	testing.expect(t, f.ended[2], "stream 5's cancelled response was not reset")
	testing.expect(t, s._pool_count == 0 && s._pool_woken == 1, "stream 7 alone was woken")

	wrote, result := h2_tunnel_try(&f)
	testing.expectf(t, result == .Pending, "the tunnel wrote %d octets ahead of stream 7 (%v)", wrote, result)
	h2_sched_pass(&f)
	testing.expectf(t, waiter.sent == 16384, "stream 7 did not get the chunk (sent %d)", waiter.sent)
}

// A server with requests open on streams 1, 3 and 5 behind a send pool of
// chunks chunks (body_chunks, two unless the test says), fed through a peer
// in memory (H2_Pool_Peer) that the test drains. Each request was answered
// with a body of bodies[i] octets (one chunk unless the test says) and its
// end, and its head is sent. The client's SETTINGS_INITIAL_WINDOW_SIZE is
// initial_window, its connection window is wide, and the streams open marks
// get a WINDOW_UPDATE of 1 MiB right after their HEADERS. response_idle_timeout
// is a minute, and the clock moves only when the test moves it.
H2_Credit :: struct {
	r:         Runtime,
	s:         ^H2_Server,
	peer:      H2_Pool_Peer,
	wire:      [dynamic]u8,
	at:        int,
	fields:    []hpack.Field,
	names:     []u8,
	reap:      [8]http2.Stream_Handle,
	streams:   [3]^H2_Server_Stream,
	exchanges: [3]^Exchange_Body,
}

H2_CREDIT_CHUNK :: 16384

h2_credit_init :: proc(
	q: ^H2_Credit,
	initial_window: u32,
	open: [3]bool,
	bodies := [3]int{H2_CREDIT_CHUNK, H2_CREDIT_CHUNK, H2_CREDIT_CHUNK},
	chunks := 2,
) {
	heap := runtime.heap_allocator()
	assert(init(&q.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	s := new(H2_Server, heap)
	q.s = s
	s._self = s
	s._driver.runtime = &q.r
	s._driver.allocator = heap
	s._driver.engine_ready = true
	s._driver.role = .Server
	s._driver.reap = q.reap[:]
	limits := H2_SERVER_DEFAULT_LIMITS
	limits.body_chunks = chunks
	limits.streams = len(q.streams)
	s._driver.limits = limits
	s._config.allocator = heap
	s._config.body_timeout = time.Hour
	s._config.response_timeout = time.Hour
	s._config.response_idle_timeout = time.Minute
	s._config.body_min_rate = -1
	options := http2.Engine_Options {
		max_stream_capacity = 2 * len(q.streams),
		control_frame_bytes = 256,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
	}
	config := http2.Config {
		role                    = .Server,
		limits                  = limits,
		initial_stream_capacity = 2 * len(q.streams),
	}
	assert(http2.connection_init(&s._driver.engine, config, options, heap) == nil)
	q.fields = make([]hpack.Field, 32, heap)
	q.names = make([]u8, 4096, heap)
	s._driver.fields, s._driver.names = q.fields, q.names

	q.wire = make([dynamic]u8, heap)
	q.peer.out.allocator, q.peer.inbox.allocator = heap, heap
	append(&q.wire, http2.CLIENT_PREFACE)
	w := initial_window
	settings := [6]u8{0, 4, u8(w >> 24), u8(w >> 16), u8(w >> 8), u8(w)}
	h2_pool_frame(&q.wire, 4, 0, 0, settings[:])
	h2_pool_frame(&q.wire, 8, 0, 0, []u8{0x7f, 0xff, 0, 0})
	block := H2_ONE_GET
	for i in 0 ..< len(q.streams) {
		id := u32(1 + 2 * i)
		h2_pool_frame(&q.wire, 1, 5, id, block[:])
		if open[i] {
			h2_pool_frame(&q.wire, 8, 0, id, []u8{0, 0x10, 0, 0})
		}
	}
	handles: [len(q.streams)]http2.Stream_Handle
	opened := 0
	for _ in 0 ..< 1000 {
		fed := http2.connection_feed(&s._driver.engine, q.wire[q.at:], 1 << 20)
		assert(fed.error == nil)
		q.at += fed.consumed
		for {
			view, ok := http2.connection_poll(&s._driver.engine)
			if !ok {
				break
			}
			if event, is_headers := view.payload.(http2.Headers_Event); is_headers {
				handles[(event.wire_stream_id - 1) / 2] = event.stream
				opened += 1
			}
			assert(http2.connection_event_release(&s._driver.engine, view.token) == nil)
		}
		h2_pool_drain(&s._driver.engine, &q.peer, 1 << 30)
		if q.at == len(q.wire) && opened == len(q.streams) && fed.status != .Yield {
			break
		}
	}
	assert(opened == len(q.streams))

	status := [1]hpack.Field{{":status", "200", false}}
	for i in 0 ..< len(q.streams) {
		body := make([]u8, bodies[i], heap)
		defer delete(body, heap)
		x := new(Exchange_Body, heap)
		assert(exchange_init(x, .GET, {}, heap) == nil)
		assert(exchange_respond(x, {status = 200, content_length = i64(bodies[i])}) == nil)
		chunk, made := owned.copy_bounded(body, bodies[i], heap)
		assert(made == nil)
		assert(exchange_submit(x, &chunk) == .Accepted)
		assert(exchange_finish(x) == nil)
		st := new(H2_Server_Stream, heap)
		st.server = s
		st.handle = handles[i]
		st.input.end = true
		st.request.method = "GET"
		st.exchange = x
		assert(http2.connection_send_headers(&s._driver.engine, st.handle, status[:], false) == nil)
		st.head_sent, st.answered = true, true
		st.deadline = h2_server_stream_deadline(s, st)
		q.streams[i], q.exchanges[i] = st, x
	}
	h2_pool_drain(&s._driver.engine, &q.peer, 1 << 30)
	clear(&q.peer.out)
	q.peer.parsed = 0
	s._requests = make([]^H2_Server_Stream, len(q.streams), heap)
	copy(s._requests, q.streams[:])
	s._high = len(s._requests)
	h2_test_schedule(s)
}

h2_credit_destroy :: proc(q: ^H2_Credit) {
	heap := runtime.heap_allocator()
	for x in q.exchanges {
		exchange_destroy(x)
		free(x, heap)
	}
	for st in q.streams {
		free(st, heap)
	}
	delete(q.s._requests, heap)
	assert(http2.connection_destroy(&q.s._driver.engine) == nil)
	h2_test_server_free(q.s, heap)
	delete(q.fields, heap)
	delete(q.names, heap)
	delete(q.wire)
	delete(q.peer.out)
	delete(q.peer.inbox)
	assert(destroy(&q.r) == nil)
}

// The client sends one frame: the engine reads it, and the server's event
// branch takes what it raises, as the driver's pump hands it over.
h2_credit_send :: proc(q: ^H2_Credit, kind, flags: u8, stream: u32, payload: []u8) {
	s := q.s
	h2_pool_frame(&q.wire, kind, flags, stream, payload)
	for _ in 0 ..< 100 {
		fed := http2.connection_feed(&s._driver.engine, q.wire[q.at:], 1 << 20)
		assert(fed.error == nil)
		q.at += fed.consumed
		for {
			view, ok := http2.connection_poll(&s._driver.engine)
			if !ok {
				break
			}
			if _, is_reset := view.payload.(http2.Reset_Event); is_reset {
				assert(h2_server_event(s, view) == .Release)
			}
			assert(http2.connection_event_release(&s._driver.engine, view.token) == nil)
		}
		if q.at == len(q.wire) && fed.status != .Yield {
			return
		}
	}
	assert(false, "the frame was not read")
}

// Output passes, each followed by a write of all the engine queued.
h2_credit_passes :: proc(q: ^H2_Credit, passes: int) {
	for _ in 0 ..< passes {
		h2_server_outputs(q.s)
		h2_pool_drain(&q.s._driver.engine, &q.peer, 1 << 30)
	}
}

// The DATA octets, and whether an END_STREAM, the client received on stream.
h2_credit_received :: proc(q: ^H2_Credit, stream: u32) -> (octets: int, ended: bool) {
	frames := h2_wire_frames(q.peer.out[:], context.temp_allocator)
	for frame in frames {
		if frame.stream == stream && frame.kind == 0 {
			octets += frame.length
			ended = ended || frame.flags & 1 != 0
		}
	}
	return
}

// Plan 150: a stream whose send window is zero took a send pool chunk the
// engine then held until credit came, so a client that set
// SETTINGS_INITIAL_WINDOW_SIZE to 0 on body_chunks streams pinned the whole
// pool until response_idle_timeout, and a stream the client did grant a
// window waited for a chunk all that time. Streams 1 and 3 have no window,
// stream 5 a wide one: stream 5's response goes out at once, with the clock
// standing still, and streams 1 and 3 hold no chunk.
@(test)
h2_server_serves_a_stream_beside_streams_without_window :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 0, {false, false, true})
	defer h2_credit_destroy(&q)

	h2_credit_passes(&q, 4)
	octets, ended := h2_credit_received(&q, 5)
	testing.expectf(t, octets == H2_CREDIT_CHUNK && ended, "stream 5 received %v octets, end %v", octets, ended)
	testing.expect(t, q.streams[2].request.closed && !q.streams[2].request.reset, "stream 5 did not complete")
	for st in q.streams[:2] {
		output, ok := http2.connection_stream_output(&q.s._driver.engine, st.handle)
		testing.expect(t, ok)
		testing.expectf(t, output.chunks == 0, "stream %v holds %v chunks without a window", st.handle.stream_id, output.chunks)
		testing.expectf(t, st.sent == 0 && !st.request.closed, "stream %v moved without a window", st.handle.stream_id)
	}
}

// A stream that waits for its own window costs no visit while it waits, and
// the client's WINDOW_UPDATE for it brings it back through the engine's
// watch: its response goes out on the next pass, and the stream still
// without credit keeps waiting.
@(test)
h2_server_wakes_a_stream_when_credit_arrives :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 0, {false, false, true})
	defer h2_credit_destroy(&q)
	s := q.s

	h2_credit_passes(&q, 4)
	testing.expect_value(t, q.streams[0].credit, H2_Server_Credit.Stream)
	testing.expect_value(t, q.streams[1].credit, H2_Server_Credit.Stream)
	testing.expect(t, !q.streams[0].ready && !q.streams[1].ready, "a credit waiter is on the ready list")
	visits := s._visits
	h2_credit_passes(&q, 4)
	testing.expect_value(t, s._visits, visits)

	h2_credit_send(&q, 8, 0, 1, []u8{0, 0x10, 0, 0})
	testing.expect(t, q.streams[0].ready, "the credit did not wake stream 1")
	h2_credit_passes(&q, 4)
	octets, ended := h2_credit_received(&q, 1)
	testing.expectf(t, octets == H2_CREDIT_CHUNK && ended, "stream 1 received %v octets, end %v", octets, ended)
	testing.expect(t, q.streams[0].request.closed && !q.streams[0].request.reset, "stream 1 did not complete")
	testing.expect_value(t, q.streams[1].credit, H2_Server_Credit.Stream)
	testing.expect_value(t, q.streams[1].sent, i64(0))
}

// With the connection's window spent (the engine's count set to zero here,
// as responses that used it up would leave it), every stream waits for the
// connection's credit on the server's list, at no visit per pass, and takes
// no chunk. The client's WINDOW_UPDATE for the connection wakes them all, in
// the order they began to wait, and each response goes out.
@(test)
h2_server_waits_for_the_connections_window :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 65535, {false, false, false})
	defer h2_credit_destroy(&q)
	s := q.s
	s._driver.engine._state._inbound._send_window = 0

	h2_credit_passes(&q, 2)
	testing.expect_value(t, s._credit_count, 3)
	order := 0
	for at := s._credit_head; at != nil; at = at.credit_next {
		testing.expect_value(t, at, q.streams[order])
		testing.expect_value(t, at.credit, H2_Server_Credit.Connection)
		output, _ := http2.connection_stream_output(&s._driver.engine, at.handle)
		testing.expect_value(t, output.chunks, 0)
		order += 1
	}
	visits := s._visits
	h2_credit_passes(&q, 4)
	testing.expect_value(t, s._visits, visits)

	// A stream's own credit does not open the connection's window: the
	// stream it woke waits for the connection's again.
	h2_credit_send(&q, 8, 0, 3, []u8{0, 0, 0, 1})
	h2_credit_passes(&q, 2)
	testing.expect_value(t, s._credit_count, 3)
	testing.expect_value(t, q.streams[1].credit, H2_Server_Credit.Connection)

	h2_credit_send(&q, 8, 0, 0, []u8{0, 0x10, 0, 0})
	h2_credit_passes(&q, 8)
	testing.expect_value(t, s._credit_count, 0)
	for st in q.streams {
		octets, ended := h2_credit_received(&q, st.handle.stream_id)
		testing.expectf(t, octets == H2_CREDIT_CHUNK && ended, "stream %v received %v octets, end %v", st.handle.stream_id, octets, ended)
	}
}

// A client that resets a stream waiting for credit, for its own window or the
// connection's, ends it there: it leaves the waiters, and the output pass's
// checks (h2_server_ready_check) find no waiter left behind. The stream still
// waiting goes on once it has credit.
@(test)
h2_server_resets_a_stream_waiting_for_credit :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 0, {false, false, true})
	defer h2_credit_destroy(&q)
	s := q.s
	s._driver.engine._state._inbound._send_window = 0

	h2_credit_passes(&q, 2)
	testing.expect_value(t, q.streams[0].credit, H2_Server_Credit.Stream)
	testing.expect_value(t, q.streams[1].credit, H2_Server_Credit.Stream)
	testing.expect_value(t, q.streams[2].credit, H2_Server_Credit.Connection)
	testing.expect_value(t, s._credit_count, 1)

	h2_credit_send(&q, 3, 0, 1, []u8{0, 0, 0, 8})
	h2_credit_send(&q, 3, 0, 5, []u8{0, 0, 0, 8})
	for i in ([]int{0, 2}) {
		st := q.streams[i]
		testing.expect(t, st.request.closed && st.request.reset, "the reset stream did not close")
		testing.expect_value(t, st.reason, Error(.Peer_Reset))
		testing.expect_value(t, st.credit, H2_Server_Credit.None)
	}
	testing.expect_value(t, s._credit_count, 0)
	testing.expect(t, s._credit_head == nil && s._credit_tail == nil, "the credit waiters are not empty")
	h2_credit_passes(&q, 2)

	h2_credit_send(&q, 8, 0, 3, []u8{0, 0x10, 0, 0})
	h2_credit_send(&q, 8, 0, 0, []u8{0, 0x10, 0, 0})
	h2_credit_passes(&q, 4)
	octets, ended := h2_credit_received(&q, 3)
	testing.expectf(t, octets == H2_CREDIT_CHUNK && ended, "stream 3 received %v octets, end %v", octets, ended)
}

// SETTINGS raising SETTINGS_INITIAL_WINDOW_SIZE gives every open stream the
// difference (RFC 9113 section 6.9.2): the streams that waited for their
// window at zero are woken by it and send their responses.
@(test)
h2_server_wakes_streams_when_settings_raise_the_window :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 0, {false, false, true})
	defer h2_credit_destroy(&q)

	h2_credit_passes(&q, 4)
	testing.expect_value(t, q.streams[0].credit, H2_Server_Credit.Stream)
	testing.expect_value(t, q.streams[1].credit, H2_Server_Credit.Stream)

	h2_credit_send(&q, 4, 0, 0, []u8{0, 4, 0, 1, 0, 0})
	testing.expect(t, q.streams[0].ready && q.streams[1].ready, "the raised window did not wake the streams")
	h2_credit_passes(&q, 6)
	for st in q.streams[:2] {
		octets, ended := h2_credit_received(&q, st.handle.stream_id)
		testing.expectf(t, octets == H2_CREDIT_CHUNK && ended, "stream %v received %v octets, end %v", st.handle.stream_id, octets, ended)
	}
}

// A request that waited for a send pool chunk and then found its window
// closed (SETTINGS lowered it) leaves the pool waiters, giving its claim to
// the next, but keeps its ticket: once its credit comes it waits for a chunk
// where it waited before, ahead of a stream that began to wait after it.
@(test)
h2_server_keeps_a_pool_waiters_turn_across_a_credit_wait :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 65535, {false, false, false})
	defer h2_credit_destroy(&q)
	s := q.s
	first, later := q.streams[1], q.streams[2]

	// Stream 1's chunk and stream 3's fill the pool, framed as the pass's
	// flush frames them, and the peer reads none; stream 5 waits for a chunk.
	h2_server_outputs(s)
	assert(http2.connection_flush(&s._driver.engine, 1 << 20).error == nil)
	testing.expect(t, q.streams[0].sent > 0 && first.sent > 0, "streams 1 and 3 took no chunk")
	testing.expect(t, later.pool_wait, "stream 5 does not wait for a chunk")

	// Stream 5's window closes while it waits; a visit finds it so.
	h2_credit_send(&q, 4, 0, 0, []u8{0, 4, 0, 0, 0, 0})
	h2_server_ready(later)
	h2_server_outputs(s)
	testing.expect_value(t, later.credit, H2_Server_Credit.Stream)
	testing.expect(t, !later.pool_wait && later.pool_kept, "stream 5 did not keep its turn")
	ticket := later.pool_ticket

	// Its credit comes while the pool is still full: it waits for a chunk
	// again, with the ticket it had.
	h2_credit_send(&q, 8, 0, 5, []u8{0, 0x10, 0, 0})
	h2_server_outputs(s)
	testing.expect(t, later.pool_wait && !later.pool_kept, "stream 5 does not wait for a chunk again")
	testing.expect_value(t, later.pool_ticket, ticket)
	h2_credit_passes(&q, 6)
	octets, ended := h2_credit_received(&q, 5)
	testing.expectf(t, octets == H2_CREDIT_CHUNK && ended, "stream 5 received %v octets, end %v", octets, ended)
}

// A tunnel whose stream has no send window has no room to write, and its
// write does not wait among the send pool's waiters: the chunk would only be
// held until credit came. Credit short of the engine's smallest DATA frame
// gives it no room either (the dribble rule, h2_tunnel_window_least); a
// window that holds the frame does.
@(test)
h2_tunnel_has_no_room_without_a_window :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 0, {false, false, true})
	defer h2_credit_destroy(&q)
	s := q.s
	d := &s._driver
	d.hooks.owner, d.hooks.pool_admit = s, h2_server_pool_admit
	st := q.streams[0]
	state := H2_Tunnel_State {
		driver = d,
		handle = st.handle,
		owner  = st,
	}
	st.tunnel = &state
	defer st.tunnel = nil

	testing.expect_value(t, h2_tunnel_room(&state, true), 0)
	testing.expect(t, !st.pool_wait && !st.pool_woken, "the tunnel waits for a chunk without a window")
	h2_credit_send(&q, 8, 0, 1, []u8{0, 0, 0, 100})
	testing.expect_value(t, h2_tunnel_room(&state, true), 0)
	h2_credit_send(&q, 8, 0, 1, []u8{0, 0x10, 0, 0})
	testing.expect_value(t, h2_tunnel_room(&state, true), d.limits.frame_payload_bytes)
}

// CVE-2019-9511 (data dribble): a client that grants credit an octet at a
// time must not get a DATA frame per octet. A tunnel's write goes only when
// it fits whole in the window or the window holds the engine's smallest DATA
// frame (data_frame_min_bytes, 1 KiB), as a response's does: a 4 KiB write
// waits through a window of 1 and of 1023 octets and goes once the window
// holds 1024, and a 10-octet write goes whole in a window of 100.
@(test)
h2_tunnel_waits_out_a_dribbled_window :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 1, {false, false, true})
	defer h2_credit_destroy(&q)
	d := &q.s._driver
	state := H2_Tunnel_State {
		driver = d,
		handle = q.streams[0].handle,
	}

	state.write_need = 4096
	testing.expect_value(t, h2_tunnel_room(&state, true), 0)
	h2_credit_send(&q, 8, 0, 1, []u8{0, 0, 0x03, 0xfe})
	testing.expect_value(t, h2_tunnel_room(&state, true), 0)
	h2_credit_send(&q, 8, 0, 1, []u8{0, 0, 0, 1})
	testing.expect_value(t, h2_tunnel_room(&state, true), 1024)

	// A small write goes once it fits whole, as a response's last frame does.
	other := H2_Tunnel_State {
		driver     = d,
		handle     = q.streams[1].handle,
		write_need = 10,
	}
	testing.expect_value(t, h2_tunnel_room(&other, true), 0)
	h2_credit_send(&q, 8, 0, 3, []u8{0, 0, 0, 99})
	testing.expect_value(t, h2_tunnel_room(&other, true), 100)
}

// A tunnel waiting for a send pool chunk whose window then closes keeps its
// turn: the wake it would get goes to the next waiter, and once the credit
// comes its readiness puts it back among the waiters by its ticket, ahead
// of a response that began to wait after it, while response demand keeps
// the waiters' barrier up all along.
@(test)
h2_tunnel_keeps_its_pool_turn_across_a_credit_wait :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 65535, {false, true, true}, {H2_CREDIT_CHUNK, 2 * H2_CREDIT_CHUNK, H2_CREDIT_CHUNK}, 1)
	defer h2_credit_destroy(&q)
	s := q.s
	d := &s._driver
	d.hooks.owner, d.hooks.pool_admit = s, h2_server_pool_admit
	tunneled, first, second := q.streams[0], q.streams[1], q.streams[2]
	tunneled.exchange = nil
	state := H2_Tunnel_State {
		driver = d,
		handle = tunneled.handle,
		owner  = tunneled,
	}
	tunneled.tunnel = &state

	// Stream 3's first frame takes the pool's one chunk; the tunnel's write
	// waits for it, then stream 5's response, given to it only now, behind
	// the tunnel.
	second.exchange = nil
	h2_server_outputs(s)
	assert(http2.connection_flush(&d.engine, 1 << 20).error == nil)
	testing.expect(t, first.sent > 0, "stream 3 took no chunk")
	state.write_need = 100
	testing.expect_value(t, h2_tunnel_room(&state, true), 0)
	testing.expect(t, tunneled.pool_wait, "the tunnel does not wait for a chunk")
	ticket := tunneled.pool_ticket
	second.exchange = q.exchanges[2]
	h2_server_ready(second)
	h2_server_outputs(s)
	testing.expect(t, second.pool_wait && second.pool_ticket > ticket, "stream 5 does not wait behind the tunnel")

	// The tunnel's window closes; stream 3's frame is written. The wake
	// skips the tunnel, which keeps its ticket, and stream 5 takes the chunk.
	h2_credit_send(&q, 4, 0, 0, []u8{0, 4, 0, 0, 0, 0})
	h2_pool_drain(&d.engine, &q.peer, 1 << 30)
	h2_server_outputs(s)
	assert(http2.connection_flush(&d.engine, 1 << 20).error == nil)
	testing.expect(t, !tunneled.pool_wait && !tunneled.pool_woken && tunneled.pool_kept, "the tunnel lost its turn")
	testing.expect(t, second.sent > 0, "stream 5 did not get the chunk the tunnel could not take")
	testing.expect(t, first.pool_wait, "stream 3's second chunk does not wait")
	testing.expect_value(t, h2_tunnel_room(&state), 0)

	// The credit: readiness puts the tunnel back by its ticket, ahead of
	// stream 3, and the next free chunk is the tunnel's.
	h2_credit_send(&q, 8, 0, 1, []u8{0, 0x10, 0, 0})
	testing.expect_value(t, h2_tunnel_room(&state), 0)
	testing.expect(t, tunneled.pool_wait && s._pool_head == tunneled, "the tunnel does not lead the waiters")
	testing.expect_value(t, tunneled.pool_ticket, ticket)
	h2_pool_drain(&d.engine, &q.peer, 1 << 30)
	h2_server_outputs(s)
	testing.expect(t, tunneled.pool_woken, "the tunnel was not woken first")
	testing.expect(t, first.pool_wait, "stream 3 was woken ahead of the tunnel")
	testing.expect_value(t, h2_tunnel_room(&state, true), d.limits.frame_payload_bytes)
	tunneled.tunnel = nil
}

// A window short of the engine's smallest DATA frame (1 octet here) pins the
// pool as a zero window does: the engine holds a chunk past it
// (output_window_short). Streams 1 and 3 take none, and stream 5's response
// goes out at once.
@(test)
h2_server_takes_no_chunk_for_a_window_short_of_a_frame :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 1, {false, false, true})
	defer h2_credit_destroy(&q)

	h2_credit_passes(&q, 4)
	octets, ended := h2_credit_received(&q, 5)
	testing.expectf(t, octets == H2_CREDIT_CHUNK && ended, "stream 5 received %v octets, end %v", octets, ended)
	for st in q.streams[:2] {
		output, _ := http2.connection_stream_output(&q.s._driver.engine, st.handle)
		testing.expectf(t, output.chunks == 0, "stream %v holds %v chunks", st.handle.stream_id, output.chunks)
		testing.expect_value(t, st.credit, H2_Server_Credit.Stream)
		testing.expect_value(t, st.sent, i64(0))
	}
}

// A chunk is no larger than the window lets out: with 2000 octets of window,
// each stream sends 2000 octets of its body, holds no chunk for the rest, and
// waits for credit, which sends the rest.
@(test)
h2_server_bounds_a_chunk_by_the_window :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 2000, {false, false, false})
	defer h2_credit_destroy(&q)

	h2_credit_passes(&q, 4)
	for st in q.streams {
		octets, ended := h2_credit_received(&q, st.handle.stream_id)
		testing.expectf(t, octets == 2000 && !ended, "stream %v received %v octets, end %v", st.handle.stream_id, octets, ended)
		output, _ := http2.connection_stream_output(&q.s._driver.engine, st.handle)
		testing.expectf(t, output.chunks == 0 && output.frames == 0, "stream %v holds %v", st.handle.stream_id, output)
		testing.expect_value(t, st.credit, H2_Server_Credit.Stream)
	}

	rest := u32(H2_CREDIT_CHUNK - 2000)
	h2_credit_send(&q, 8, 0, 1, []u8{0, 0, u8(rest >> 8), u8(rest)})
	h2_credit_passes(&q, 4)
	octets, ended := h2_credit_received(&q, 1)
	testing.expectf(t, octets == H2_CREDIT_CHUNK && ended, "stream 1 received %v octets, end %v", octets, ended)
}

// The ingress's wait for records goes on while its take misses the unit it
// was told is at hand (the turn moved to an older waiter): each round waits
// again, until it is queued or refused, and gives up only after
// H2_INGRESS_WAIT_ROUNDS rounds that each found the unit and missed it.
@(test)
h2_ingress_wait_rounds_wait_again_until_queued :: proc(t: ^testing.T) {
	Fake :: struct {
		retries: int,
		calls:   int,
		takes:   int,
	}
	records := TLS_Records {
		wait = proc(user: rawptr, size, count: int) -> TLS_Record_Wait {
			f := cast(^Fake)user
			f.calls += 1
			return .Retry if f.calls <= f.retries else .Waiting
		},
	}
	miss :: proc(user: rawptr) -> bool {
		(cast(^Fake)user).takes += 1
		return false
	}
	f := Fake{retries = 3}
	records.user = &f
	waits, ok := h2_ingress_wait_rounds(records, miss, &f)
	testing.expect(t, waits && ok, "not queued after the take missed three times")
	testing.expect_value(t, f.takes, 3)
	f = {retries = 1 << 20}
	waits, ok = h2_ingress_wait_rounds(records, miss, &f)
	testing.expect(t, !waits && !ok, "a take that always misses never gave up")
	testing.expect_value(t, f.calls, H2_INGRESS_WAIT_ROUNDS)
}
