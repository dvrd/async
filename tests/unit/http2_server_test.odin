package async

import "base:sanitizer"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:strings"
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
	testing.expect_value(t, config.write_timeout, H2_DEFAULT_WRITE_TIMEOUT)
	testing.expect_value(t, config.write_timeout, 60 * time.Second)
	testing.expect_value(t, config.response_rate_grace, H2_DEFAULT_RESPONSE_RATE_GRACE)
	testing.expect_value(t, config.response_rate_grace, 60 * time.Second)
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
			{write_timeout = -time.Second},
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

	wide, wide_error := budget.create_root({bytes = 1 << 30, streams = 1000, jobs = 1})
	testing.expect_value(t, wide_error, budget.Scope_Error.None)
	defer budget.release_scope(&wide)
	_, kept, kept_valid := h2_server_config_resolve({scope = wide})
	testing.expect(t, kept_valid)
	testing.expect_value(t, kept.streams, 100)
}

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
	result, ok := h2_response_fields(fields[:], names[:], .OK, headers, 5, true, "GET")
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
		result, ok := h2_response_fields(fields[:], names[:], HTTP_Status(item.status), nil, item.length, true, item.method)
		testing.expect(t, ok)
		has := false
		for field in result {
			has = has || field.name == "content-length"
		}
		testing.expectf(t, has == item.want, "%v: content-length %v", item, has)
	}
}

@(test)
h2_response_fields_trailers_and_overflow :: proc(t: ^testing.T) {
	fields: [3]hpack.Field
	names: [32]u8
	result, ok := h2_response_fields(fields[:], names[:], .None, []http.Header{{"Grpc-Status", "0"}}, -1, false)
	testing.expect(t, ok)
	testing.expect_value(t, len(result), 1)
	if len(result) == 1 {
		testing.expect_value(t, result[0].name, "grpc-status")
	}

	_, too_many := h2_response_fields(fields[:], names[:], .OK, []http.Header{{"a", "1"}, {"b", "2"}, {"c", "3"}}, -1, false)
	testing.expect(t, !too_many)
	_, too_long := h2_response_fields(fields[:], names[:], .OK, []http.Header{{"a-very-long-header-name-indeed-yes", "1"}}, -1, false)
	testing.expect(t, !too_long)
}

@(test)
h2_response_head_check_refuses_a_head_past_the_bounds :: proc(t: ^testing.T) {
	d := new(H2_Driver)
	defer free(d)
	d.allocator = context.allocator
	head := http.Response_Head{status = .OK, headers = {{"x-a", "1"}}, content_length = 0}
	roomy := H2_Limits{header_fields = 128, header_list_bytes = 16384}
	many: [128]http.Header

	for &header in many {
		header = {"x-a", "1"}
	}

	d.limits = roomy
	testing.expect_value(t, h2_response_head_check(d, head, "GET"), nil)
	most := http.Response_Head{status = .OK, headers = many[:125], content_length = 0}
	testing.expect_value(t, h2_response_head_check(d, most, "GET"), nil)
	most.headers = many[:]
	testing.expect_value(t, h2_response_head_check(d, most, "GET"), Error(.Capacity))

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

@(test)
h2_response_fields_add_date_to_final_responses :: proc(t: ^testing.T) {
	fields: [6]hpack.Field
	names: [128]u8
	now := "Wed, 16 Dec 2026 08:49:37 GMT"
	result, ok := h2_response_fields(fields[:], names[:], .OK, nil, 2, true, "GET", now)
	testing.expect(t, ok)
	testing.expect_value(t, len(result), 3)
	if len(result) == 3 {
		testing.expect_value(t, result[2].name, "date")
		testing.expect_value(t, result[2].value, now)
	}
	result, ok = h2_response_fields(fields[:], names[:], .OK, []http.Header{{"Date", "Sun, 06 Nov 1994 08:49:37 GMT"}}, -1, false, "GET", now)
	testing.expect(t, ok)
	testing.expect_value(t, len(result), 2)
	if len(result) == 2 {
		testing.expect_value(t, result[1].value, "Sun, 06 Nov 1994 08:49:37 GMT")
	}
	result, ok = h2_response_fields(fields[:], names[:], .Continue, nil, -1, false, "GET", now)
	testing.expect(t, ok && len(result) == 1)
	result, ok = h2_response_fields(fields[:], names[:], .None, []http.Header{{"x", "1"}}, -1, false, "GET", now)
	testing.expect(t, ok && len(result) == 1)
	tight: [1]hpack.Field
	_, fits := h2_response_fields(tight[:], names[:], .OK, nil, -1, false, "GET", now)
	testing.expect(t, !fits)
}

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
	testing.expect_value(t, h2_server_begin(&s, &task, &stream, {}, handler, nil), .Wrong_Task)
}

@(test)
h2_calls_on_an_unbegun_server_fail :: proc(t: ^testing.T) {
	s: H2_Server
	buffer: [4]u8
	_, read := h2_request_read(&s, {}, buffer[:])
	testing.expect_value(t, read, .Not_Initialized)
	testing.expect_value(t, h2_respond(&s, {}, nil), .Not_Initialized)
	testing.expect_value(t, h2_respond_trailers(&s, {}, nil), .Not_Initialized)
	tunnel: H2_Tunnel
	testing.expect_value(t, h2_tunnel_accept(&s, {}, .OK, nil, &tunnel), .Not_Initialized)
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

	event: http2.Event_Payload = http2.Reset_Event{stream = st.handle, code = .Cancel}
	testing.expect(t, h2_driver_event_tunnel(d, &event) == state, "the tunnel takes its RST_STREAM")
	h2_tunnel_event(d, state, &event)
	h2_server_outputs(s)
	testing.expect(t, st.request.closed && st.request.reset, "the request closed with a reset")
	testing.expect_value(t, h2_server_closed(st), Error(.Peer_Reset))
}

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
		reap: [2]u32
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
		view: http2.Event_Payload = http2.Reset_Event{stream = st.handle, wire_stream_id = 1, code = sample.code, remote = sample.remote}
		_ = h2_server_event(s, &view)
		testing.expectf(t, st.request.closed && st.request.reset, "%v (remote %v): the request did not close", sample.code, sample.remote)
		testing.expectf(t, st.reason == sample.reason, "%v (remote %v): reason %v, want %v", sample.code, sample.remote, st.reason, sample.reason)
	}
}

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

@(test)
h2_server_shutdown_deadline_limits_what_is_still_leaving :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	s._self = s
	s._driver.runtime = &r
	s._driver.close_timeout = time.Second
	h2_server_shutdown(s, deadline_after(&r, time.Second))
	testing.expect(t, h2_server_check_shutdown(s), "the shutdown is seen")
	testing.expect_value(t, s._driver.close_deadline, Deadline{})
	r.started._nsec -= i64(2 * time.Second)
	testing.expect(t, h2_server_check_shutdown(s), "the deadline passed")
	close := s._driver.close_deadline
	testing.expect(t, close != {}, "the end of an answer has no limit")
	testing.expect(t, close.at <= deadline_after(&r, time.Second).at, "a limit past close_timeout")
}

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

@(test)
h2_driver_without_idle_timeout_has_no_idle_deadline :: proc(t: ^testing.T) {
	d: H2_Driver
	testing.expect_value(t, h2_driver_idle(&d), Deadline{})
}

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
	sink: H2_Test_Sink
	h2_test_sink_attach(&d.engine, &sink)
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
	sink: H2_Test_Sink
	h2_test_sink_attach(&d.engine, &sink)
	defer _ = http2.connection_destroy(&d.engine)
	d.engine_ready = true
	d.refill_at = deadline_after(&r, 0)
	testing.expect(t, !h2_driver_output_full(d), "an empty queue")

	payload: [8]u8
	for http2.control_enqueue_state(d.engine._state, {length = 8, kind = .Ping}, payload[:]) == nil {
		testing.expect(t, !d.failed, "the connection lives")
	}

	status, _ := http2.connection_output_status(&d.engine)
	testing.expect_value(t, status.limit, 4)
	testing.expect_value(t, status.count, 4)
	testing.expect(t, h2_driver_output_full(d), "a queue at its limit")
}

@(test)
h2_tunnel_refused_head_returns_events_to_the_role :: proc(t: ^testing.T) {
	state: H2_Tunnel_State
	state.head_pending = true
	h2_tunnel_head_received(&state, .OK)
	testing.expect(t, !state.head_pending && !state.closed && !state.refused, "a 2xx opens it")
	state = {head_pending = true}
	h2_tunnel_head_received(&state, .Not_Found)
	testing.expect(t, state.closed && state.refused, "a 404 closes and refuses it")
}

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

	h2_tunnel_wake_set(&b, deadline_after(&r, 0))
	testing.expect(t, b.dirty && b.wake_at == {})
	testing.expect(t, h2_driver_tunnels(&d))
	testing.expect_value(t, seen_b.steps, 1)
	testing.expect_value(t, seen_a.steps, 0)
	testing.expect_value(t, h2_driver_next_deadline(&d), later)

	h2_tunnel_wake_set(&a, deadline_after(&r, time.Minute))
	r.started._nsec -= i64(2 * time.Minute)
	testing.expect(t, h2_driver_tunnels(&d))
	testing.expect_value(t, seen_a.steps, 1)
	testing.expect_value(t, a.wake_at, Deadline{})

	h2_tunnel_wake_set(&a, deadline_after(&r, time.Minute))
	a.step = nil
	testing.expect_value(t, h2_driver_next_deadline(&d), Deadline{})
	b.step = step
	h2_tunnel_wake_set(&b, later)
	h2_tunnel_wake_set(&b, {})
	testing.expect_value(t, h2_driver_next_deadline(&d), Deadline{})
}

@(test)
h2_driver_wait_closing_survives_a_failed_wait :: proc(t: ^testing.T) {
	yields, _, failed := run_on_task(t, proc(p: ^Wait_Probe) {
		stream := new(Stream)
		defer free(stream)
		failing_wait_stream(stream)
		pending := new(Stream_Bridge)
		defer free(pending)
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

H2_Pool_Rule :: enum {
	One,
	Always_Ahead,
	Gate,
}

H2_Pool_Result :: struct {
	refused, rounds, latest_first: int,
	room_refused:                  int,
	finished:                      bool,
}

h2_pool_frame :: proc(wire: ^[dynamic]u8, kind, flags: u8, stream: u32, payload: []u8) {
	n := len(payload)
	header := [9]u8{u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream)}
	append(wire, ..header[:])
	append(wire, ..payload)
}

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
	if p.parsed > 1 << 20 {
		remove_range(&p.out, 0, p.parsed)
		p.parsed = 0
	}
}

h2_pool_drain :: proc(c: ^http2.Connection, p: ^H2_Pool_Peer, budget: int) {
	defer {
		h2_pool_answer(p)
		for p.at < len(p.inbox) {
			fed := http2.connection_feed(c, p.inbox[p.at:], 1 << 20)
			assert(fed.error == nil)
			p.at += fed.consumed
			if fed.consumed == 0 && fed.work_used == 0 {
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
	sink: H2_Test_Sink
	h2_test_sink_attach(&c, &sink)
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
		opened = sink.opened
		copy(handles[:], sink.handles[:])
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
	for result in ([3]H2_Pool_Result{one, ahead, gate}) {
		testing.expect_value(t, result.room_refused, 0)
	}
}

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
	sink: H2_Test_Sink
	h2_test_sink_attach(&s._driver.engine, &sink)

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
		opened = sink.opened
		copy(handles[:], sink.handles[:])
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
		assert(http2.connection_destroy(&s._driver.engine) == nil)
		for x in exchanges {
			if x != nil {
				exchange_destroy(x)
				free(x, heap)
			}
		}
		delete(exchanges, heap)
		for st in streams {
			if st != nil {
				h2_test_stream_free(st, heap)
			}
		}
		delete(streams, heap)
	}
	for i in 0 ..< STREAMS {
		x := new(Exchange_Body, heap)
		exchanges[i] = x
		assert(exchange_init(x, .GET, {}, heap) == nil)
		assert(exchange_respond(x, {status = .OK, content_length = 2 * CHUNK}) == nil)
		chunk, made := owned.copy_bounded(body, 2 * CHUNK, heap)
		assert(made == nil)
		assert(exchange_submit(x, &chunk) == .Accepted)
		assert(exchange_finish(x) == nil)
		st := new(H2_Server_Stream, heap)
		st.server = s
		st.handle = handles[i]
		h2_test_bind(st, x)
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

H2_Queued :: struct {
	sink: H2_Test_Sink,
	r:         Runtime,
	s:         ^H2_Server,
	peer:      H2_Pool_Peer,
	wire:      [dynamic]u8,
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
	h2_test_sink_attach(&s._driver.engine, &q.sink)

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
		opened = q.sink.opened
		copy(handles[:], q.sink.handles[:])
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
			st.deadline = h2_server_stream_deadline(s, st)
			continue
		}
		assert(exchange_respond(x, {status = .OK, content_length = -1}) == nil)
		chunk, made := owned.copy_bounded(body, CHUNK, heap)
		assert(made == nil)
		assert(exchange_submit(x, &chunk) == .Accepted)
		h2_test_bind(st, x)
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
	assert(http2.connection_destroy(&q.s._driver.engine) == nil)
	for x in q.exchanges {
		exchange_destroy(x)
		free(x, heap)
	}
	for st in q.streams {
		h2_test_stream_free(st, heap)
	}
	delete(q.s._requests, heap)
	h2_test_server_free(q.s, heap)
	delete(q.wire)
	delete(q.peer.out)
	delete(q.peer.inbox)
	assert(destroy(&q.r) == nil)
}

h2_queued_advance :: proc(q: ^H2_Queued, d: time.Duration) {
	q.r.started._nsec -= i64(d)
}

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
			assert(exchange_respond(q.exchanges[2], {status = .No_Content, content_length = 0}) == nil)
			assert(exchange_finish(q.exchanges[2]) == nil)
			h2_test_answer(s, waiting, q.exchanges[2])
		}
		h2_server_outputs(s)
		testing.expectf(t, waiting.head_sent == answers && !waiting.request.closed, "answers %v: head sent %v", answers, waiting.head_sent)
		testing.expectf(t, q.streams[1].sent == 0 && q.streams[1].pool_wait, "answers %v: stream 3 no longer waits for the pool", answers)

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
	time.sleep(GATE_OBSERVATION)
	testing.expect(t, !sync.atomic_load(&p.destroyed), "the destroy waited for the read in progress")
	testing.expect_value(t, p.s._stats.resumes, u64(7))
	any_thread_leave(&p.s._gate)
	thread.join(destroyer)
	thread.destroy(destroyer)
	testing.expect(t, sync.atomic_load(&p.destroyed))
	testing.expect_value(t, h2_server_stats(&p.s), H2_Server_Stats{})
}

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

h2_test_copy :: proc(st: ^H2_Server_Stream, summary: http2.Header_Summary) -> H2_Copy {
	pool := new(budget.Block_Pool)
	config := budget.Block_Pool_Config {
		block_bytes = REQUEST_BLOCK_BYTES,
		keep        = 1,
		backing     = context.allocator,
	}
	assert(budget.block_pool_init(pool, config) == .None)
	assert(budget.arena_init(&st.arena, pool) == .None)
	return h2_server_copy_request(st, summary, H1_DEFAULT_REQUEST_BYTES)
}

h2_test_copied_free :: proc(st: ^H2_Server_Stream) {
	pool := st.arena.pool
	budget.arena_destroy(&st.arena)
	budget.block_pool_destroy(pool)
	free(pool)
}

h2_server_test_summary :: proc(t: ^testing.T, fields: []hpack.Field) -> http2.Header_Summary {
	summary, error := http2.headers_validate(fields, .Request)
	testing.expect_value(t, error, nil)
	return summary
}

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
	testing.expect(t, h2_test_copy(&st, h2_server_test_summary(t, fields)) == .Copied, "copied")
	defer h2_test_copied_free(&st)
	want := []http.Header{{"cookie", "a=1; b=2"}, {"accept", "*/*"}}
	testing.expect_value(t, len(st.request.headers), len(want))
	for header, i in st.request.headers {
		if i < len(want) {
			testing.expect_value(t, header, want[i])
		}
	}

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
	testing.expect(t, h2_test_copy(&none, h2_server_test_summary(t, empty)) == .Copied, "copied")
	defer h2_test_copied_free(&none)
	testing.expect_value(t, len(none.request.headers), 1)
	if len(none.request.headers) == 1 {
		testing.expect_value(t, none.request.headers[0], http.Header{"accept", "*/*"})
	}
}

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
	testing.expect(t, h2_test_copy(&st, h2_server_test_summary(t, fields)) == .Copied, "copied")
	defer h2_test_copied_free(&st)
	want := []http.Header{{"accept", "*/*"}, {"cookie", "a=1; b=2; c=3"}, {"x-trace", "7"}}
	testing.expect_value(t, len(st.request.headers), len(want))
	for header, i in st.request.headers {
		if i < len(want) {
			testing.expect_value(t, header, want[i])
		}
	}
	testing.expect_value(
		t,
		st.arena.offset - budget.ARENA_BLOCK_HEADER,
		3 * size_of(http.Header) +
		len("GEThttpsa.example/") +
		len("accept*/*cookiea=1; b=2; c=3x-trace7"),
	)

	single: H2_Server_Stream
	testing.expect(t, h2_test_copy(&single, h2_server_test_summary(t, fields[:6])) == .Copied, "copied")
	defer h2_test_copied_free(&single)
	testing.expect_value(t, len(single.request.headers), 2)
	if len(single.request.headers) == 2 {
		testing.expect_value(t, single.request.headers[1], http.Header{"cookie", "a=1"})
	}
}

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
	testing.expect(t, h2_test_copy(&st, built) == .Copied, "copied")
	defer h2_test_copied_free(&st)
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
	forgeries := []Forged{{1, 9, 1, 8}, {2, 4, 1, 8}, {2, 17, 1, 3}, {3, 17, 1, 8}}
	for forgery, n in forgeries {
		forged := built
		forged.counted = true
		forged.regular_fields, forged.regular_bytes = forgery.regular_fields, forgery.regular_bytes
		forged.cookies, forged.cookie_bytes = forgery.cookies, forgery.cookie_bytes
		refused: H2_Server_Stream
		testing.expectf(t, h2_test_copy(&refused, forged) == .Refused, "forgery %d copied", n)
		testing.expectf(t, refused.request.headers == nil, "forgery %d", n)
		h2_test_copied_free(&refused)
	}

	honest := built
	honest.counted = true
	honest.regular_fields, honest.regular_bytes, honest.cookies, honest.cookie_bytes = 2, 17, 1, 8
	same: H2_Server_Stream
	testing.expect(t, h2_test_copy(&same, honest) == .Copied, "copied")
	defer h2_test_copied_free(&same)
	testing.expect_value(t, len(same.request.headers), len(want))
}

@(test)
h2_server_copy_request_takes_the_authority_from_host :: proc(t: ^testing.T) {
	fields := []hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "//foo/../bar", false},
		{"host", "example.org:8443", false},
	}
	st: H2_Server_Stream
	testing.expect(t, h2_test_copy(&st, h2_server_test_summary(t, fields)) == .Copied, "copied")
	defer h2_test_copied_free(&st)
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
	testing.expect(t, h2_test_copy(&both, h2_server_test_summary(t, with_authority)) == .Copied, "copied")
	defer h2_test_copied_free(&both)
	testing.expect_value(t, both.request.authority, "example.org:8443")

	other := []hpack.Field{{":method", "GET", false}, {":scheme", "x-other", false}, {":path", "/", false}}
	none: H2_Server_Stream
	testing.expect(t, h2_test_copy(&none, h2_server_test_summary(t, other)) == .Copied, "copied")
	defer h2_test_copied_free(&none)
	testing.expect_value(t, none.request.authority, "")
}

@(test)
h2_expects_continue_matches_the_one_expectation :: proc(t: ^testing.T) {
	testing.expect(t, h2_expects_continue({{"accept", "*/*"}, {"expect", "100-continue"}}))
	testing.expect(t, h2_expects_continue({{"expect", "100-CONTINUE"}}))
	testing.expect(t, !h2_expects_continue({{"expect", "100-continue, x"}}))
	testing.expect(t, !h2_expects_continue({{"x-expect", "100-continue"}}))
	testing.expect(t, !h2_expects_continue(nil))
}

@(test)
h2_response_fields_trim_padded_values :: proc(t: ^testing.T) {
	fields: [8]hpack.Field
	names: [128]u8
	headers := []http.Header{{"X-A", " a"}, {"X-B", "b\t"}, {"X-C", " \tc d\t "}, {"X-E", " "}}
	built, ok := h2_response_fields(fields[:], names[:], .OK, headers, 3, true)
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
	_, invalid := http2.headers_validate(built, .Response)
	testing.expect_value(t, invalid, nil)

	trailers, trailed := h2_response_fields(fields[:], names[:], .None, []http.Header{{"X-Sum", "\tabc "}}, -1, false)
	testing.expect(t, trailed && len(trailers) == 1 && trailers[0].value == "abc")
}

H2_Wire_Frame :: struct {
	kind, flags: u8,
	stream:      u32,
	length:      int,
	payload:     []u8,
}

h2_wire_frames :: proc(out: []u8, allocator := context.allocator) -> []H2_Wire_Frame {
	frames := make([dynamic]H2_Wire_Frame, allocator)
	at := 0
	for at + 9 <= len(out) {
		length := int(out[at]) << 16 | int(out[at + 1]) << 8 | int(out[at + 2])
		stream := (u32(out[at + 5]) & 0x7f) << 24 | u32(out[at + 6]) << 16 | u32(out[at + 7]) << 8 | u32(out[at + 8])
		append(&frames, H2_Wire_Frame{out[at + 3], out[at + 4], stream, length, out[at + 9:][:length]})
		at += 9 + length
	}
	return frames[:]
}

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
	sink: H2_Test_Sink
	h2_test_sink_attach(&s._driver.engine, &sink)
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
	h2_pool_frame(&wire, 4, 0, 0, nil)
	block := [11]u8{0x02, 4, 'H', 'E', 'A', 'D', 0x87, 0x84, 0x41, 0x01, 'a'}
	h2_pool_frame(&wire, 1, 5, 1, block[:])
	handle: http2.Stream_Handle
	opened := false
	at := 0
	for _ in 0 ..< 1000 {
		fed := http2.connection_feed(&s._driver.engine, wire[at:], 1 << 20)
		assert(fed.error == nil)
		at += fed.consumed
		handle, opened = sink.handle, sink.opened > 0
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
	assert(exchange_respond(x, {status = .OK, content_length = 2}) == nil)
	chunk, made := owned.copy_bounded(transmute([]u8)string("ok"), 2, heap)
	assert(made == nil)
	assert(exchange_submit(x, &chunk) == .Accepted)
	assert(exchange_finish(x) == nil)
	st := new(H2_Server_Stream, heap)
	st.server = s
	defer h2_test_stream_free(st, heap)
	st.handle = handle
	h2_test_bind(st, x)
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
	testing.expectf(t, st.final_sent, "the response did not end: head_sent %v waits %d state %v frames %v", st.head_sent, st.store.waits, x.state, frames)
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

@(test)
h2_server_reads_host_cancelled_for_an_exchange_the_handler_ended :: proc(t: ^testing.T) {
	h2_host_cancelled_case(t, false)
	h2_host_cancelled_case(t, true)
}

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
	sink: H2_Test_Sink
	h2_test_sink_attach(&s._driver.engine, &sink)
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
	h2_pool_frame(&wire, 4, 0, 0, nil)
	block := [6]u8{0x82, 0x87, 0x84, 0x41, 0x01, 'a'}
	h2_pool_frame(&wire, 1, 5, 1, block[:])
	handle: http2.Stream_Handle
	opened := false
	at := 0
	for _ in 0 ..< 1000 {
		fed := http2.connection_feed(&s._driver.engine, wire[at:], 1 << 20)
		assert(fed.error == nil)
		at += fed.consumed
		handle, opened = sink.handle, sink.opened > 0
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
		assert(exchange_respond(x, {status = .OK, content_length = 2}) == nil)
		if failed {
			assert(exchange_fail(x, .Wrong_Phase))
		} else {
			assert(exchange_cancel(x))
		}
		st := new(H2_Server_Stream, heap)
		st.server = s
		defer h2_test_stream_free(st, heap)
		st.handle = handle
		h2_test_bind(st, x)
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

H2_One :: struct {
	sink: H2_Test_Sink,
	r:      Runtime,
	s:      ^H2_Server,
	st:     ^H2_Server_Stream,
	x:      ^Exchange_Body,
	peer:   H2_Pool_Peer,
	wire:   [dynamic]u8,
}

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
	h2_test_sink_attach(&s._driver.engine, &o.sink)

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
		handle, opened = o.sink.handle, o.sink.opened > 0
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
	h2_test_bind(o.st, o.x)
	o.st.input.end = ended
	o.st.request.method = "GET"
	s._requests = make([]^H2_Server_Stream, 1, heap)
	s._high = len(s._requests)
	s._requests[0] = o.st
	h2_test_schedule(s)
}

h2_one_destroy :: proc(o: ^H2_One) {
	heap := runtime.heap_allocator()
	assert(http2.connection_destroy(&o.s._driver.engine) == nil)
	exchange_destroy(o.x)
	free(o.x, heap)
	h2_test_stream_free(o.st, heap)
	delete(o.s._requests, heap)
	h2_test_server_free(o.s, heap)
	delete(o.wire)
	delete(o.peer.out)
	delete(o.peer.inbox)
	assert(destroy(&o.r) == nil)
}

h2_one_advance :: proc(o: ^H2_One, d: time.Duration) {
	o.r.started._nsec -= i64(d)
}

H2_ONE_GET :: [6]u8{0x82, 0x87, 0x84, 0x41, 0x01, 'a'}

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
	assert(exchange_respond(o.x, {status = .OK, headers = headers, content_length = 0}) == nil)
	head := http.Response_Head{status = .OK, headers = headers, content_length = 0}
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

@(test)
h2_server_resets_a_fixed_deadline_while_frames_keep_leaving :: proc(t: ^testing.T) {
	CHUNK :: 16384
	PASSES :: 16
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	heap := runtime.heap_allocator()
	assert(exchange_respond(o.x, {status = .OK, content_length = -1}) == nil)
	body := make([]u8, 2 * PASSES * CHUNK, heap)
	defer delete(body, heap)
	chunk, made := owned.copy_bounded(body, len(body), heap)
	assert(made == nil)
	assert(exchange_submit(o.x, &chunk) == .Accepted)
	o.st.deadline_set, o.st.deadline_fixed = true, deadline_after(&o.r, time.Second)
	o.st.deadline = h2_server_stream_deadline(o.s, o.st)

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

@(test)
h2_server_judges_an_expired_deadline_on_the_next_pass :: proc(t: ^testing.T) {
	for moves in ([]bool{true, false}) {
		o: H2_One
		block := H2_ONE_GET
		h2_one_init(&o, block[:], true)
		o.s._config.response_idle_timeout = time.Second
		heap := runtime.heap_allocator()
		assert(exchange_respond(o.x, {status = .OK, content_length = -1}) == nil)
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

@(test)
h2_driver_write_stall_restarts_per_stall :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	d := new(H2_Driver)
	defer free(d)
	d.runtime = &r
	d.engine_ready = true
	d.write_timeout = 3 * time.Second
	tls := Stream_TLS{write_started = true}
	stream := Stream{kind = .TLS_Server, _tls = &tls}
	d.stream = &stream
	advance :: proc(r: ^Runtime, d: time.Duration) {
		r.started._nsec -= i64(d)
	}

	for _ in 0 ..< 30 * 60 * 30 {
		h2_driver_write_stall(d)
		for _ in 0 ..< 2 {
			advance(&r, time.Second)
			h2_driver_write_stall(d)
		}
		stream._sent += 1
		if d.peer_gone {
			break
		}
	}
	testing.expect(t, !d.peer_gone, "a stall within write_timeout cut the connection")

	tls.write_done = true
	h2_driver_write_stall(d)
	testing.expect_value(t, d.write_deadline, Deadline{})
	advance(&r, time.Minute)
	testing.expect(t, !h2_driver_write_stall(d), "a connection with nothing to send has no stall")
	tls.write_done = false
	h2_driver_write_stall(d)
	ticks := 0
	for ticks < 10 && !d.peer_gone {
		advance(&r, time.Second)
		h2_driver_write_stall(d)
		ticks += 1
	}
	testing.expect(t, d.peer_gone, "a stall past write_timeout after 30 h of stalls was not cut")
	testing.expectf(t, ticks == 3 || ticks == 4, "cut after %d s, not within a second of write_timeout", ticks)
	testing.expect_value(t, d.error, Error(.Deadline_Exceeded))
}

@(test)
h2_driver_cuts_a_silent_client_sooner_while_the_server_is_pressed :: proc(t: ^testing.T) {
	Case :: struct {
		pressed_from, took: int,
		rate:               int,
		cut:                [2]int,
	}

	for the_case in ([]Case {
			{1000, 0, -1, {60, 61}},
			{1000, 0, 500, {60, 61}},
			{0, 0, -1, {5, 6}},
			{3, 0, 500, {5, 6}},
			{20, 0, -1, {20, 21}},
			{0, 100, 500, {6, 8}},
			{1000, 100, 500, {75, 78}},
			{0, 2000, 500, {0, 0}},
		}) {
		o: H2_One
		block := H2_ONE_GET
		h2_one_init(&o, block[:], true)
		defer h2_one_destroy(&o)
		d := &o.s._driver
		tls := Stream_TLS{write_started = true}
		stream := Stream{kind = .TLS_Server, _tls = &tls}
		pressed := false
		config, _, valid := h2_server_config_resolve({response_min_rate = the_case.rate})
		testing.expect(t, valid)
		d.stream, d.write_timeout, d.output_grace = &stream, config.write_timeout, config.response_rate_grace
		d.output_rate, d.output_blocked = i64(max(the_case.rate, 0)), true
		d.hooks = {
			owner   = &pressed,
			busy    = proc(owner: rawptr) -> bool { return true },
			rated   = proc(owner: rawptr) -> bool { return true },
			pressed = proc(owner: rawptr) -> bool { return (cast(^bool)owner)^ },
		}
		http.rate_begin(&d.output, d.output_rate, d.output_grace)
		cut := 0

		for second in 1 ..= 100 {
			pressed = second >= the_case.pressed_from
			h2_driver_write_stall(d)
			h2_driver_output_rate(d)
			h2_one_advance(&o, time.Second)
			stream._sent += the_case.took
			h2_driver_write_stall(d)
			h2_driver_output_rate(d)
			if d.peer_gone {
				cut = second
				break
			}
		}

		testing.expectf(t, cut >= the_case.cut[0] && cut <= the_case.cut[1], "%v: cut in second %d", the_case, cut)
	}
}

@(test)
h2_server_asks_its_host_whether_it_is_pressed :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	pressed := false
	o.s._user, o.s._config.pressed = &pressed, proc(user: rawptr) -> bool { return (cast(^bool)user)^ }
	testing.expect(t, !h2_server_pressed(o.s))
	pressed = true
	testing.expect(t, h2_server_pressed(o.s))
	o.s._config.pressed = nil
	testing.expect(t, !h2_server_pressed(o.s), "a server of its own is never pressed")
}

@(test)
h2_driver_write_stall_spares_a_server_without_records :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	d := &o.s._driver
	tls: Stream_TLS
	stream := Stream{kind = .TLS_Server, _tls = &tls}
	d.stream, d.write_timeout = &stream, 3 * time.Second
	ping: [dynamic]u8
	defer delete(ping)
	h2_pool_frame(&ping, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, 8})
	testing.expect_value(t, http2.connection_feed(&d.engine, ping[:], 1 << 20).consumed, len(ping))
	testing.expect(t, h2_driver_output_pending(d), "the ping has no answer")

	for waits in ([]bool{true, false}) {
		tls.outgoing_waits = waits
		for _ in 0 ..< 10 {
			h2_driver_write_stall(d)
			h2_one_advance(&o, time.Second)
		}
		testing.expectf(t, d.peer_gone == !waits, "cut (waiting for records %v) %v", waits, d.peer_gone)
	}
}

@(test)
h2_driver_closes_after_its_last_octets_left :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	d := new(H2_Driver)
	defer free(d)
	tls := Stream_TLS{write_started = true}
	stream := Stream{kind = .TLS_Server, _tls = &tls}
	d.runtime, d.engine_ready, d.stream = &r, true, &stream
	d.idle_timeout, d.close_timeout = 3 * time.Second, time.Second
	d.hooks.streams = proc(_: rawptr) -> bool { return false }

	for shutdown in ([]bool{false, true}) {
		d.shutdown, d.close_deadline, tls.write_done = shutdown, {}, false
		for _ in 0 ..< 100 {
			h2_driver_deadlines(d)
			r.started._nsec -= i64(time.Second)
		}
		testing.expectf(t, d.close_deadline == {}, "closing (shutdown %v) with an answer under way", shutdown)
		tls.write_done = true
		h2_driver_deadlines(d)
		testing.expectf(t, (d.close_deadline != {}) == shutdown, "closing (shutdown %v) as its answer ended", shutdown)
		r.started._nsec -= i64(2 * time.Second)
		h2_driver_deadlines(d)
		testing.expectf(t, d.close_deadline != {}, "open (shutdown %v) after idle_timeout", shutdown)
	}
}

@(test)
h2_driver_that_still_owes_something_is_not_idle :: proc(t: ^testing.T) {
	ping := [17]u8{2 = 8, 3 = 6}
	for owes in 0 ..< 8 {
		output, refused, waits := owes & 1 != 0, owes & 2 != 0, owes & 4 != 0
		o: H2_One
		block := H2_ONE_GET
		h2_one_init(&o, block[:], true)
		defer h2_one_destroy(&o)
		d := &o.s._driver
		tls: Stream_TLS
		stream := Stream{kind = .TLS_Server, _tls = &tls, _refused = refused}
		d.stream, d.request_waits = &stream, waits
		d.idle_timeout, d.close_timeout = 3 * time.Second, time.Hour
		d.idle_deadline = h2_driver_idle(d)
		d.hooks.streams = proc(_: rawptr) -> bool { return false }
		if output {
			fed := http2.connection_feed(&d.engine, ping[:], 1 << 20)
			testing.expect_value(t, fed.consumed, len(ping))
		}
		testing.expect_value(t, h2_driver_output_pending(d), output)

		for _ in 0 ..< 10 {
			h2_driver_deadlines(d)
			h2_one_advance(&o, time.Second)
		}
		busy := output && refused || waits
		testing.expectf(t, (d.close_deadline == {}) == busy, "output %v, refused %v, request waits %v: closing %v", output, refused, waits, d.close_deadline != {})
	}
}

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
	started := time.tick_now()
	http.rate_begin(&d.output, 1000, time.Hour)
	d.output_blocked, d.output_charged = true, true

	testing.expect(t, h2_server_body_rate(o.s, o.st), "the body's account began")
	h2_driver_output_tick(d)
	for _ in 0 ..< 4 {
		h2_one_advance(&o, 200 * time.Millisecond)
		h2_server_mark(o.st)
		h2_server_run_handlers(o.s)
		testing.expect(t, h2_server_body_rate(o.s, o.st), "the body's account failed")
		h2_driver_output_tick(d)
	}
	real := time.tick_since(started)
	for charged in ([]time.Duration{o.st.rate.charged, d.output.charged}) {
		testing.expectf(t, charged >= 800 * time.Millisecond && charged <= 800 * time.Millisecond + real, "charged %v for 800 ms of waits and %v of real time", charged, real)
	}
}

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
		h2_test_answer(s, st, probe.o.x)
		probe.clock, probe.pending = s._driver.clock, st.deadline_pending
		probe.deadline = st.deadline
		assert(st.deadline == before)
		return .Waiting
	}
	exchange_store_end(o.st.store)
	o.st.exchange, o.st.store, o.x._store = nil, nil, nil
	assert(exchange_respond(o.x, {status = .OK, content_length = 0}) == nil)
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

@(test)
h2_server_release_lowers_the_slots_in_use :: proc(t: ^testing.T) {
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	slots: [4]^H2_Server_Stream
	s._requests = slots[:]
	s._high = len(s._requests)
	s._driver.allocator = context.allocator
	for i in 0 ..< 3 {
		s._requests[i] = h2_server_stream_new(s)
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
}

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

@(test)
h2_server_free_slot_is_the_first_one_free :: proc(t: ^testing.T) {
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	slots: [4]^H2_Server_Stream
	s._requests = slots[:]
	s._driver.allocator = context.allocator
	testing.expect_value(t, h2_server_free_slot(s), 0)
	for i in 0 ..< 4 {
		s._requests[i] = h2_server_stream_new(s)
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

@(test)
h2_driver_buffer_goes_back_without_the_octets_of_its_frames :: proc(t: ^testing.T) {
	d := new(H2_Driver)
	defer free(d)
	d.limits = {frame_payload_bytes = 16384, header_list_bytes = 4096, header_fields = 16}
	bytes := h2_buffer_bytes(d.limits)
	region, allocated := mem.alloc_bytes(bytes, budget.BLOCK_ALIGNMENT)
	assert(allocated == nil)
	defer pool_region_free(region)
	pool: budget.Block_Pool
	assert(budget.block_pool_init_fixed(&pool, region, bytes, 1, nil) == .None)
	defer budget.block_pool_destroy(&pool)
	d.buffers = &pool

	for give in ([?]proc(d: ^H2_Driver){h2_driver_buffer_settle, h2_driver_buffer_end}) {
		assert(h2_driver_buffer_ready(d))
		testing.expect_value(t, d.scratch_written, 0)
		for written in ([3]int{100, 16384, 200}) {
			scratch := h2_driver_scratch_take(d)
			mem.set(raw_data(scratch), 0xaa, written)
			h2_driver_scratch_give(d, scratch, written)
		}
		give(d)
		testing.expect(t, d.buffer == nil)
		raw, taken := budget.block_take(&pool)
		assert(taken == nil)
		testing.expect(t, mem.check_zero(raw[size_of(budget.Block_Link):bytes]), "octets of a frame are left")
		budget.block_give(&pool, raw)
	}
}

@(test)
h2_server_stream_records_come_from_blocks_wiped_on_return :: proc(t: ^testing.T) {
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	s._driver.allocator = context.allocator
	records: [H2_SPARE_BLOCKS]^H2_Server_Stream
	for &st in records {
		st = h2_server_stream_new(s)
		assert(st != nil)
		testing.expect_value(t, st.pins, 1)
		testing.expect(t, rawptr(st) == rawptr(uintptr(st.arena.first) + budget.ARENA_BLOCK_HEADER))
	}
	last := records[H2_SPARE_BLOCKS - 1]
	fields := []hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "a.example", false},
		{":path", "/secret", false},
		{"authorization", "Bearer secret", false},
	}
	summary, validated := http2.headers_validate(fields, .Request)
	testing.expect_value(t, validated, nil)
	testing.expect_value(t, h2_server_copy_request(last, summary, REQUEST_BLOCK_BYTES), H2_Copy.Copied)
	testing.expect_value(t, last.request.headers[0].value, "Bearer secret")
	last.dirty, last.sent = true, 7
	block := cast([^]u8)last.arena.first
	testing.expect(t, last.arena.current == last.arena.first, "the head fits the record's block")
	used := last.arena.offset
	for st in records {
		h2_server_free_stream(s, st)
	}
	testing.expect_value(t, s._own_blocks.spares, H2_SPARE_BLOCKS)

	raw, taken := budget.block_take(s._blocks)
	testing.expect_value(t, taken, nil)
	testing.expect(t, raw == block, "the block given back last is taken first")
	written := 0
	for b in raw[budget.ARENA_BLOCK_HEADER:used] {
		if b != 0 do written += 1
	}
	testing.expect_value(t, written, 0)
	view := string(raw[:s._blocks.block_bytes])
	testing.expect(t, !strings.contains(view, "secret"), "no byte of the request is left")
	budget.block_give(s._blocks, raw)

	again := h2_server_stream_new(s)
	testing.expect(t, cast([^]u8)again.arena.first == block, "the record comes from the same block")
	testing.expect(t, !again.dirty && again.sent == 0, "a zero record")
	h2_server_free_stream(s, again)
}

@(test)
h2_server_stream_block_outlives_its_record_while_a_body_is_lent :: proc(t: ^testing.T) {
	s := new(H2_Server)
	defer h2_test_server_free(s, context.allocator)
	s._driver.allocator = context.allocator
	st := h2_server_stream_new(s)
	assert(st != nil)
	h2_server_stream_pin(st)
	h2_server_free_stream(s, st)
	testing.expect_value(t, s._own_blocks.spares, 0)
	testing.expect_value(t, st.pins, 1)
	h2_server_body_release(nil, st)
	testing.expect_value(t, s._own_blocks.spares, 1)
}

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
	again, ok := h2_tunnel_create(&d, {stream_id = 7}, nil)
	assert(ok)
	testing.expect(t, d.tunnels[0] == again, "the first free slot")
	h2_tunnel_release(&d, states[1])
	testing.expect_value(t, len(h2_driver_tunnel_slots(&d)), 1)
	h2_tunnel_release(&d, again)
	testing.expect_value(t, len(h2_driver_tunnel_slots(&d)), 0)
}

h2_test_server_free :: proc(s: ^H2_Server, allocator: mem.Allocator) {
	h2_server_blocks_destroy(s)
	if len(s._due) > 0 {
		delete(s._due, s._config.allocator)
		delete(s._by_slot, s._config.allocator)
	}
	free(s, allocator)
}

h2_test_store :: proc(st: ^H2_Server_Stream, x: ^Exchange_Body) -> ^Exchange_Store {
	if st.arena.pool == nil {
		assert(st.pins == 0)
		assert(budget.arena_init(&st.arena, h2_server_blocks(st.server)) == .None)
		st.pins = 1
	}
	store, refused := exchange_store_make(x, &st.arena, st)
	assert(refused == nil)
	return store
}

h2_test_answer :: proc(s: ^H2_Server, st: ^H2_Server_Stream, x: ^Exchange_Body) {
	h2_server_answer(s, st, x, h2_test_store(st, x))
}

h2_test_bind :: proc(st: ^H2_Server_Stream, x: ^Exchange_Body) {
	store := h2_test_store(st, x)
	st.exchange, st.store, x._store = x, store, store
	for exchange_release_body(x) {}
}

h2_test_stream_free :: proc(st: ^H2_Server_Stream, allocator: mem.Allocator) {
	if st.arena.pool != nil {
		exchange_store_end(st.store)
		h2_server_stream_unpin(st)
		assert(st.pins == 0)
	}
	free(st, allocator)
}

h2_test_index :: proc(s: ^H2_Server, by_slot: []^H2_Server_Stream) {
	s._by_slot = by_slot
	for st in h2_server_slots(s) {
		if st != nil {
			h2_server_slot_set(s, st)
		}
	}
}

h2_test_reserve :: proc(s: ^H2_Server) {
	if s._config.allocator.procedure == nil {
		s._config.allocator = runtime.heap_allocator()
	}
	s._requests_max = max(s._requests_max, len(s._requests), 8)
	assert(s._due == nil && s._by_slot == nil)
	s._due = make([]^H2_Server_Stream, s._requests_max, s._config.allocator)
	s._by_slot = make([]^H2_Server_Stream, s._requests_max, s._config.allocator)
}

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
	h2_server_mark(&streams[3])
	h2_server_mark(&streams[1])
	testing.expect(t, h2_server_unmark(&s) == &streams[3])
	testing.expect(t, h2_server_unmark(&s) == &streams[1])
}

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
		chunk := owned.Chunk {
			data      = source.storage[:c.size],
			storage   = source.storage[:min(c.storage, 16)],
			allocator = budget.allocator(source.binding),
		}
		assert(exchange_respond(o.x, {status = .OK, content_length = i64(c.size)}) == nil)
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

@(test)
h2_driver_write_due_never_holds_a_control_frame :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	d := &o.s._driver
	status, _ := http2.connection_output_status(&d.engine)
	testing.expect_value(t, status.count, 0)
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

h2_one_written :: proc(engine: ^http2.Connection) {
	for {
		view, ok := http2.connection_output_front(engine)
		if !ok do break
		assert(http2.connection_output_advance(engine, view.token, len(view.bytes)) == nil)
	}
}

h2_one_no_barrier_left :: proc(o: ^H2_One) {
	engine := &o.s._driver.engine
	for {
		if _, error := http2.connection_submit_ping(engine); error != nil do break
	}
	for {
		if _, error := http2.connection_submit_settings(engine, nil); error != nil do break
	}
	h2_one_written(engine)
}

h2_one_reset_without_barrier :: proc(o: ^H2_One) {
	h2_one_no_barrier_left(o)
	assert(http2.connection_reset(&o.s._driver.engine, o.st.handle, .Cancel) == nil)
}

@(test)
h2_driver_engine_moves_when_it_takes_frames_again :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	d := &o.s._driver
	h2_one_no_barrier_left(&o)
	assert(http2.connection_shutdown_begin(&d.engine) == nil)
	testing.expect(t, h2_driver_engine(d), "the GOAWAY")
	h2_one_written(&d.engine)
	testing.expect(t, h2_driver_refuses(d), "only the hold is left")
	testing.expect(t, h2_driver_engine(d), "another pass, the engine takes frames again")
	testing.expect(t, !h2_driver_refuses(d))
	testing.expect(t, !h2_driver_engine(d), "nothing is left to do")
}

@(test)
h2_driver_engine_moves_when_it_delivers_an_event :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	d := &o.s._driver
	assert(http2.connection_sink(&d.engine, h2_driver_sink, d) == nil)
	d.hooks = {
		owner = &o,
		event = proc(owner: rawptr, event: ^http2.Event_Payload) -> H2_Event_Outcome { return .Release },
	}
	h2_one_reset_without_barrier(&o)
	life := &http2.receive_runtime(d.engine._state, o.st.handle)._lifecycle

	for _ in 0 ..< 32 {
		if life.reset.wire_queued do break
		_ = http2.connection_lifecycle(&d.engine, 1)
	}

	h2_one_written(&d.engine)
	http2.lifecycle_unhold(d.engine._state, http2.receive_runtime(d.engine._state, o.st.handle))
	testing.expect(t, !life.reset.event_queued && !h2_driver_refuses(d), "only the event is left")
	testing.expect(t, h2_driver_engine(d), "another pass, a handler has news")
	testing.expect(t, life.reset.event_queued && d.delivered)
	testing.expect(t, !h2_driver_engine(d), "nothing is left to do")
}

H2_Refused_Answer :: enum {
	Head,
	Too_Large,
	Trailers,
}

@(test)
h2_server_a_refused_answer_waits_without_a_yield :: proc(t: ^testing.T) {
	for kind in H2_Refused_Answer {
		h2_refused_answer_case(t, kind, true)
	}
}

@(test)
h2_server_builds_an_answer_only_once_there_is_room :: proc(t: ^testing.T) {
	for kind in H2_Refused_Answer {
		h2_refused_answer_case(t, kind, false)
	}
}

h2_refused_answer_case :: proc(t: ^testing.T, kind: H2_Refused_Answer, sendable: bool) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	s, st := o.s, o.st
	d := &s._driver
	st.oversized = kind == .Too_Large

	if kind != .Too_Large {
		assert(exchange_respond(o.x, {status = .OK, content_length = -1}) == nil)
	}

	if kind == .Trailers {
		_ = h2_server_outputs(s)
		assert(st.head_sent)
		st.response_trailers = {{"x-check", "ok"}}
	}

	defer st.response_trailers = nil
	impossible := http.Response_Head{status = HTTP_Status(1000)}
	many: [256]http.Header

	if !sendable {
		switch kind {
		case .Head:      st.head = &impossible
		case .Too_Large: st.answer = 1000
		case .Trailers:  st.response_trailers = many[:]
		}
	}

	output :: proc(kind: H2_Refused_Answer, s: ^H2_Server, st: ^H2_Server_Stream) -> bool {
		if kind == .Trailers {
			moved, _ := h2_server_output_trailers(s, st)
			return moved
		}

		wait: H2_Server_Wait
		return h2_server_output(s, st, &wait)
	}

	payload: [8]u8
	for http2.control_enqueue_state(d.engine._state, {length = 8, kind = .Ping}, payload[:]) == nil {}
	d.yield, st.ready = false, false
	testing.expectf(t, !output(kind, s, st), "%v: the engine refuses it", kind)
	testing.expectf(t, st.ready && !d.yield, "%v: the stream is ready, the turn may end", kind)
	testing.expectf(t, !st.request.closed, "%v: built without room", kind)

	h2_one_written(&d.engine)
	testing.expectf(t, output(kind, s, st), "%v: it goes out once there is room", kind)
	testing.expectf(t, st.request.closed == !sendable, "%v: closed is %v", kind, st.request.closed)
}

@(test)
h2_server_wakes_refused_streams_once_frames_are_taken :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	s, st := o.s, o.st
	engine := &s._driver.engine
	st.dirty = false
	s._dirty_head, s._dirty_tail = nil, nil
	assert(http2.control_mandatory_acquire(engine._state) == nil)
	h2_server_refused(st)
	h2_server_refused_wake(s)
	testing.expect(t, !st.dirty && st.waits_output && s._waits_output, "the engine still refuses frames")
	http2.control_mandatory_release(engine._state)
	h2_server_refused_wake(s)
	testing.expect(t, st.dirty && !s._waits_output, "the handler is called again")
	st.dirty = false
	s._dirty_head, s._dirty_tail = nil, nil
	h2_server_refused_wake(s)
	testing.expect(t, !st.dirty, "once")
}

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
	d.output_blocked = true
	testing.expect(t, !h2_driver_more(&d, false, &engine_only))
	testing.expect(t, !d.yield && !engine_only)
}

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
	sanitizer.address_unpoison(buffer[:len("GET /secret")])
	for i in size_of(budget.Block_Link) ..< len("GET /secret") {
		testing.expectf(t, buffer[i] == 0, "byte %d not zeroed", i)
	}

	testing.expect(t, h2_driver_ingress_take(&d))
	h2_driver_ingress_give(&d)
	tls_record_source_end(&records)
}

@(test)
h2_driver_ingress_is_kept_without_its_record_and_wiped_afterwards :: proc(t: ^testing.T) {
	SECRET :: "GET /secret"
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
	own: [64]u8
	arena: mem.Arena
	mem.arena_init(&arena, own[:])
	d := H2_Driver {
		stream        = &stream,
		allocator     = mem.arena_allocator(&arena),
		ingress_lazy  = true,
		ingress_bytes = H2_DEFAULT_INGRESS,
	}
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved

	assert(h2_driver_ingress_take(&d))
	d.ingress_len = copy(d.ingress, SECRET)
	d.ingress_seen = d.ingress_len
	record := raw_data(d.ingress)
	testing.expect(t, h2_driver_ingress_keep(&d))
	testing.expect_value(t, records.held, 0)
	testing.expect_value(t, string(d.ingress[:d.ingress_len]), SECRET)
	testing.expect_value(t, len(d.ingress), len(SECRET))
	sanitizer.address_unpoison(record[:len(SECRET)])

	for i in size_of(budget.Block_Link) ..< len(SECRET) {
		testing.expectf(t, record[i] == 0, "octet %d stays in the record", i)
	}

	kept := d.ingress
	testing.expect(t, h2_driver_ingress_keep(&d))
	testing.expect(t, raw_data(d.ingress) == raw_data(kept), "it is kept twice")
	h2_driver_ingress_give(&d)
	testing.expect(t, d.ingress == nil && d.ingress_len == 0 && !d.ingress_kept, "given back")
	for octet, i in kept do testing.expectf(t, octet == 0, "octet %d stays in the connection's memory", i)

	assert(h2_driver_ingress_take(&d))
	testing.expect_value(t, len(d.ingress), H2_DEFAULT_INGRESS)
	d.ingress_len = copy(d.ingress, SECRET)
	d.allocator = mem.Allocator{coding_test_refusing_allocator, nil}
	testing.expect(t, !h2_driver_ingress_keep(&d), "it is kept without memory")
	testing.expect_value(t, string(d.ingress[:d.ingress_len]), SECRET)
	testing.expect(t, records.held == TLS_RECORD_BYTES && !d.ingress_kept)
	h2_driver_ingress_give(&d)
	tls_record_source_end(&records)
}

@(test)
h2_an_ordinary_head_takes_no_memory :: proc(t: ^testing.T) {
	d := H2_Driver {
		allocator = mem.Allocator{coding_test_refusing_allocator, nil},
		limits    = {header_fields = 128, header_list_bytes = 16384},
	}
	headers: [H2_HEAD_FIELDS]http.Header

	for &header in headers {
		header = {"X-A-Name-Of-Thirty-Two-Octets-Or", "value"}
	}

	most := H2_HEAD_FIELDS - H2_HEAD_OWN_FIELDS
	assert(most * len(headers[0].name) + H2_HEAD_OWN_NAMES <= H2_HEAD_NAMES)
	head: H2_Head = ---
	fields, built := h2_driver_response_fields(&d, &head, .OK, headers[:most], 7, true, "GET", H2_DATE_SHAPE)
	testing.expect(t, built)
	testing.expect_value(t, len(fields), H2_HEAD_FIELDS)
	testing.expect_value(t, fields[1].name, "x-a-name-of-thirty-two-octets-or")
	h2_head_destroy(&head)

	_, more := h2_driver_response_fields(&d, &head, .OK, headers[:most + 1], 7, true)
	testing.expect(t, !more, "a longer head asks for memory")
	h2_head_destroy(&head)
	_, unknown := h2_driver_response_fields(&d, &head, HTTP_Status(42), headers[:1], -1, false)
	testing.expect(t, !unknown, "no section carries status 42")
	h2_head_destroy(&head)
}

@(test)
h2_a_long_head_takes_what_it_needs_and_gives_it_back :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	d := H2_Driver {
		allocator = mem.tracking_allocator(&track),
		limits    = {header_fields = 200, header_list_bytes = 16384},
	}
	headers: [150]http.Header

	for &header in headers {
		header = {"x-a-long-header-name-for-the-lists", "value"}
	}

	head: H2_Head = ---
	fields, built := h2_driver_response_fields(&d, &head, .OK, headers[:], -1, false)
	testing.expect(t, built)
	testing.expect_value(t, len(fields), 151)
	testing.expect_value(t, len(head.fields), len(headers) + H2_HEAD_OWN_FIELDS)
	testing.expect_value(t, len(head.names), len(headers) * len(headers[0].name) + H2_HEAD_OWN_NAMES)
	testing.expect_value(t, len(track.allocation_map), 2)
	h2_head_destroy(&head)
	testing.expect_value(t, track.current_memory_allocated, i64(0))

	for limits in ([]H2_Limits{{header_fields = 128, header_list_bytes = 16384}, {header_fields = 200, header_list_bytes = 4096}}) {
		d.limits = limits
		_, past := h2_driver_response_fields(&d, &head, .OK, headers[:], -1, false)
		testing.expect(t, !past, "more than the limits allow")
		testing.expect(t, len(head.fields) <= 131 || len(head.names) <= 4096, "no more memory than the limits")
		h2_head_destroy(&head)
	}

	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
h2_driver_remember_ends_the_connection_when_the_reap_list_cannot_grow :: proc(t: ^testing.T) {
	d := H2_Driver {
		allocator = mem.Allocator{coding_test_refusing_allocator, nil},
		reap_max  = 8,
	}
	d.reap = make([]u32, 2)
	defer delete(d.reap)
	d.reap[0], d.reap[1] = 1, 3
	d.reap_count = 2
	h2_driver_remember(&d, {stream_id = 5})
	testing.expect(t, d.failed, "the connection ends")
	testing.expect_value(t, d.error, Error(mem.Allocator_Error.Out_Of_Memory))
	testing.expect_value(t, d.reap_count, 2)
}

H2_Sched :: struct {
	r:         Runtime,
	s:         ^H2_Server,
	peer:      H2_Pool_Peer,
	wire:      [dynamic]u8,
	answer:    [4]int,
	chunk:     int,
	open:      [4]bool,
	tunnel:      H2_Tunnel,
	wrote:       int,
	write_error: Error,
	abandon:   [4]bool,
	exchanges: [4]^Exchange_Body,
	ended:     [4]bool,
	reason:    [4]Error,
	linger:    [4]bool,
}

h2_sched_handler :: proc(server: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result {
	f := cast(^H2_Sched)user
	heap := runtime.heap_allocator()
	i := int(request.id._handle.stream_id - 1) / 2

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
	assert(exchange_respond(x, {status = .OK, content_length = length}) == nil)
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
	h2_test_answer(server, st, x)
	return .Waiting
}

h2_sched_abandoned :: proc(user: rawptr) {
	panic("the server notified an exchange its handler abandoned")
}

h2_sched_init :: proc(
	f: ^H2_Sched,
	streams: int,
	body_chunks: int = 0,
	block: []u8 = nil,
	first_only := false,
	control_frames := 0,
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
	if control_frames > 0 {
		limits.control_frames = control_frames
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
	d.reap = make([]u32, 2 * streams, heap)
	d.reap_max = 2 * streams
	s._config.allocator = heap
	s._config.body_timeout = time.Hour
	s._config.response_timeout = time.Hour
	s._config.response_idle_timeout = time.Hour
	s._config.body_min_rate = -1
	s._config.max_request_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	s._handler, s._user = h2_sched_handler, f
	s._requests_max = 2 * streams
	assert(h2_server_lists_init(s, heap) == nil)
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
	assert(http2.connection_sink(&d.engine, h2_driver_sink, d) == nil)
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
	assert(http2.connection_destroy(&s._driver.engine) == nil)
	h2_server_blocks_destroy(s)
	delete(s._requests, heap)
	delete(s._due, heap)
	delete(s._by_slot, heap)
	delete(s._driver.reap, heap)
	delete(s._driver.tunnels, heap)
	free(s, heap)
	delete(f.wire)
	delete(f.peer.out)
	delete(f.peer.inbox)
	assert(destroy(&f.r) == nil)
}

h2_sched_pass :: proc(f: ^H2_Sched) {
	s := f.s
	d := &s._driver
	_ = h2_server_run_handlers(s)
	_ = h2_server_outputs(s)
	_ = h2_server_run_handlers(s)
	flushed := http2.connection_flush(&d.engine, 1 << 20)
	assert(flushed.error == nil)
	_ = http2.connection_lifecycle(&d.engine, 1 << 20)
}

h2_sched_stream :: proc(f: ^H2_Sched, id: u32) -> ^H2_Server_Stream {
	for st in h2_server_slots(f.s) {
		if st != nil && st.handle.stream_id == id {
			return st
		}
	}
	return nil
}

h2_sched_advance :: proc(f: ^H2_Sched, d: time.Duration) {
	f.r.started._nsec -= i64(d)
}

@(test)
h2_server_visits_a_stream_waiting_for_a_write_only_after_it :: proc(t: ^testing.T) {
	f: H2_Sched
	f.answer[0], f.chunk = 1, 2
	h2_sched_init(&f, 1)
	defer h2_sched_destroy(&f)
	s := f.s
	st := h2_sched_stream(&f, 1)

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
	testing.expect_value(t, d.reap[0], st.handle.stream_id)

	d.reap_count = 0
	h2_server_release(s, st)
	testing.expect_value(t, d.reap_count, 0)
}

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
		defer free(a)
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
		d.reap[i] = u32(101 + 2 * i)
	}
	d.reap_count = d.reap_max
	h2_server_close(s, st, true)
	testing.expect(t, !st.remembered, "the full list did not take it")

	d.reap_count = 0
	handle := st.handle
	h2_server_release(s, st)
	testing.expect_value(t, d.reap_count, 1)
	testing.expect_value(t, d.reap[0], handle.stream_id)
}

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

@(test)
h2_server_tunnel_accept_drops_the_body_rate_tick :: proc(t: ^testing.T) {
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

	task: Task
	s._driver.task = &task
	previous := rt._current_task
	rt._current_task = &task
	tunnel: H2_Tunnel
	accepted := h2_tunnel_accept(s, st.request.id, .OK, nil, &tunnel)
	rt._current_task = previous
	s._driver.task = nil
	testing.expect_value(t, accepted, nil)
	testing.expect_value(t, st.rate_check, Deadline{})
	testing.expect_value(t, h2_tunnel_room(tunnel._state), s._driver.limits.frame_payload_bytes)
	s._pool_count = 1
	testing.expect_value(t, h2_tunnel_room(tunnel._state), 0)
	s._pool_count = 0
	testing.expect(t, !st.rate_begun, "the tunnel's body rate account is still begun")
	testing.expect_value(t, s._rated, 0)
	testing.expect_value(t, st.due_at, 0)

	h2_sched_pass(&f)
	testing.expect_value(t, h2_server_next_deadline(s), Deadline{})
	h2_sched_advance(&f, 2 * time.Second)
	h2_sched_pass(&f)
	testing.expect_value(t, h2_server_next_deadline(s), Deadline{})
}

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

h2_sched_on_task :: proc(f: ^H2_Sched, call: proc(f: ^H2_Sched)) {
	task: Task
	f.s._driver.task = &task
	previous := rt._current_task
	rt._current_task = &task
	call(f)
	rt._current_task = previous
	f.s._driver.task = nil
}

@(test)
h2_server_body_min_rate_from_outside_its_handler_measures_the_body :: proc(t: ^testing.T) {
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
	x := f.exchanges[0]
	testing.expect(
		t,
		x != nil && x._notify == h2_sched_abandoned,
		"the server wrote to the abandoned exchange",
	)
}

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
	ids: [4]u32
	for st, i in streams {
		ids[i] = st.handle.stream_id
	}
	for _ in 0 ..< 16 {
		h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
		before: [4]i64
		for id, i in ids {
			before[i] = h2_test_sent(s, id)
		}
		h2_sched_pass(&f)
		for id, i in ids {
			moved := before[i] >= 0 && h2_test_sent(s, id) != before[i]
			if moved && (len(order) == 0 || order[len(order) - 1] != id) {
				append(&order, id)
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

h2_test_sent :: proc(s: ^H2_Server, id: u32) -> i64 {
	for st in s._requests {
		if st != nil && st.handle.stream_id == id {
			return st.sent
		}
	}

	return -1
}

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
	assert(exchange_respond(x, {status = .OK, content_length = 2 * CHUNK}) == nil)
	body := make([]u8, CHUNK, heap)
	defer delete(body, heap)
	for _ in 0 ..< 2 {
		chunk, made := owned.copy_bounded(body, CHUNK, heap)
		assert(made == nil)
		assert(exchange_submit(x, &chunk) == .Accepted)
	}
	assert(exchange_finish(x) == nil)
	h2_test_answer(s, second, x)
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

@(test)
h2_server_keeps_what_is_on_its_way_after_the_request_is_over :: proc(t: ^testing.T) {
	CHUNK :: 16384
	f: H2_Sched
	f.answer[0], f.chunk, f.open[0] = 3, CHUNK, true
	h2_sched_init(&f, 1)
	defer h2_sched_destroy(&f)
	s, st := f.s, h2_sched_stream(&f, 1)
	pool := h2_server_blocks(s)
	h2_sched_pass(&f)
	testing.expectf(t, st.sent > 0 && st.sent < 3 * CHUNK, "%d octets are on their way", st.sent)
	held := budget.block_pool_out(pool)
	testing.expect_value(t, held, s._tally.blocks)

	h2_server_close(s, st, true)
	h2_sched_pass(&f)
	testing.expect(t, f.ended[0] && h2_sched_stream(&f, 1) == nil, "the request is over")
	kept := budget.block_pool_out(pool)
	testing.expectf(t, kept > 0 && kept <= held, "%d of %d blocks wait for the write", kept, held)
	testing.expect_value(t, kept, s._tally.blocks)

	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	testing.expect_value(t, budget.block_pool_out(pool), 0)
	testing.expect_value(t, s._tally, budget.Block_Tally{})
}

@(test)
h2_server_a_freed_request_is_not_woken_by_its_last_frames :: proc(t: ^testing.T) {
	CHUNK :: 16384
	f: H2_Sched
	f.answer[0], f.chunk, f.open[0] = 3, CHUNK, true
	h2_sched_init(&f, 1)
	defer h2_sched_destroy(&f)
	s, st := f.s, h2_sched_stream(&f, 1)
	pool := h2_server_blocks(s)
	h2_sched_pass(&f)
	testing.expectf(t, st.sent > 0 && st.sent < 3 * CHUNK, "%d octets are on their way", st.sent)
	h2_server_dirty_remove(s, st)

	s._requests[st.slot] = nil
	h2_server_free_stream(s, st)
	testing.expect(t, budget.block_pool_out(pool) > 0, "nothing was on its way")
	testing.expect(t, f.exchanges[0]._store == nil && f.exchanges[0]._notify == nil, "the exchange was not let go")
	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	testing.expect(t, s._dirty_head == nil && s._dirty_tail == nil, "a request that is gone was woken")
	testing.expect_value(t, budget.block_pool_out(pool), 0)
}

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

	h2_pool_drain(&s._driver.engine, &f.peer, http2.FRAME_HEADER_SIZE + CHUNK)
	h2_sched_pass(&f)
	testing.expectf(
		t,
		third.sent == CHUNK,
		"the freed chunk did not go to stream 5 (sent %d)",
		third.sent,
	)
}

@(test)
h2_server_tunnel_takes_its_turn_among_pool_waiters :: proc(t: ^testing.T) {
	CHUNK :: 16384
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

	h2_sched_on_task(&f, proc(f: ^H2_Sched) {
		st := h2_sched_stream(f, 1)
		assert(h2_tunnel_accept(f.s, st.request.id, .OK, nil, &f.tunnel) == nil)
	})
	tunnel := &f.tunnel
	h2_sched_pass(&f)
	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	h2_sched_pass(&f)
	testing.expect(t, streams[1].sent == CHUNK, "stream 3 took the pool's chunk")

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

H2_CONNECT_WEBSOCKET :: [?]u8{
	0x02, 7, 'C', 'O', 'N', 'N', 'E', 'C', 'T', 0x87, 0x84, 0x41, 0x01, 'a',
	0x00, 9, ':', 'p', 'r', 'o', 't', 'o', 'c', 'o', 'l',
	9, 'w', 'e', 'b', 's', 'o', 'c', 'k', 'e', 't',
}

h2_tunnel_sched_init :: proc(f: ^H2_Sched, streams, body_chunks: int) {
	block := H2_CONNECT_WEBSOCKET
	f.answer = {-1, 0, 0, 0}
	f.chunk = 16384
	f.open = {false, true, true, true}
	h2_sched_init(f, streams, body_chunks, block[:], first_only = true)
	f.s._driver.tunnels_max = 2
	h2_sched_on_task(f, proc(f: ^H2_Sched) {
		st := h2_sched_stream(f, 1)
		assert(h2_tunnel_accept(f.s, st.request.id, .OK, nil, &f.tunnel) == nil)
	})
	h2_sched_pass(f)
	h2_pool_drain(&f.s._driver.engine, &f.peer, 1 << 30)
	h2_sched_pass(f)
}

h2_sched_submit :: proc(f: ^H2_Sched, i: int) {
	heap := runtime.heap_allocator()
	body := make([]u8, f.chunk, heap)
	defer delete(body, heap)
	chunk, made := owned.copy_bounded(body, f.chunk, heap)
	assert(made == nil)
	assert(exchange_submit(f.exchanges[i], &chunk) == .Accepted)
}

h2_tunnel_try :: proc(f: ^H2_Sched) -> (int, Error) {
	h2_sched_on_task(f, proc(f: ^H2_Sched) {
		data := [4]u8{'t', 'u', 'n', 'l'}
		f.wrote, f.write_error = h2_tunnel_write(&f.tunnel, data[:])
	})
	return f.wrote, f.write_error
}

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

	h2_pool_drain(&s._driver.engine, &f.peer, 1 << 30)
	h2_sched_pass(&f)
	testing.expect(t, tunnel_stream.pool_woken && waiter.sent == 0, "the tunnel's turn came first")
	h2_sched_pass(&f)
	testing.expect_value(t, s._pool_woken, 0)
	testing.expectf(t, waiter.sent == 16384, "stream 5 did not get the chunk (sent %d)", waiter.sent)
}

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

H2_Credit :: struct {
	sink: H2_Test_Sink,
	r:         Runtime,
	s:         ^H2_Server,
	peer:      H2_Pool_Peer,
	wire:      [dynamic]u8,
	at:        int,
	reap:      [8]u32,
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
	h2_test_sink_attach(&s._driver.engine, &q.sink)
	q.sink.server = s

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
		opened = q.sink.opened
		copy(handles[:], q.sink.handles[:])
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
		assert(exchange_respond(x, {status = .OK, content_length = i64(bodies[i])}) == nil)
		chunk, made := owned.copy_bounded(body, bodies[i], heap)
		assert(made == nil)
		assert(exchange_submit(x, &chunk) == .Accepted)
		assert(exchange_finish(x) == nil)
		st := new(H2_Server_Stream, heap)
		st.server = s
		st.handle = handles[i]
		st.input.end = true
		st.request.method = "GET"
		h2_test_bind(st, x)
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
	assert(http2.connection_destroy(&q.s._driver.engine) == nil)
	for x in q.exchanges {
		exchange_destroy(x)
		free(x, heap)
	}
	for st in q.streams {
		h2_test_stream_free(st, heap)
	}
	delete(q.s._requests, heap)
	h2_test_server_free(q.s, heap)
	delete(q.wire)
	delete(q.peer.out)
	delete(q.peer.inbox)
	assert(destroy(&q.r) == nil)
}

h2_credit_send :: proc(q: ^H2_Credit, kind, flags: u8, stream: u32, payload: []u8) {
	s := q.s
	h2_pool_frame(&q.wire, kind, flags, stream, payload)
	for _ in 0 ..< 100 {
		fed := http2.connection_feed(&s._driver.engine, q.wire[q.at:], 1 << 20)
		assert(fed.error == nil)
		q.at += fed.consumed
		if q.at == len(q.wire) && fed.status != .Yield {
			return
		}
	}
	assert(false, "the frame was not read")
}

h2_credit_passes :: proc(q: ^H2_Credit, passes: int) {
	for _ in 0 ..< passes {
		h2_server_outputs(q.s)
		h2_pool_drain(&q.s._driver.engine, &q.peer, 1 << 30)
	}
}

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

@(test)
h2_server_keeps_a_pool_waiters_turn_across_a_credit_wait :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 65535, {false, false, false})
	defer h2_credit_destroy(&q)
	s := q.s
	first, later := q.streams[1], q.streams[2]

	h2_server_outputs(s)
	assert(http2.connection_flush(&s._driver.engine, 1 << 20).error == nil)
	testing.expect(t, q.streams[0].sent > 0 && first.sent > 0, "streams 1 and 3 took no chunk")
	testing.expect(t, later.pool_wait, "stream 5 does not wait for a chunk")

	h2_credit_send(&q, 4, 0, 0, []u8{0, 4, 0, 0, 0, 0})
	h2_server_ready(later)
	h2_server_outputs(s)
	testing.expect_value(t, later.credit, H2_Server_Credit.Stream)
	testing.expect(t, !later.pool_wait && later.pool_kept, "stream 5 did not keep its turn")
	ticket := later.pool_ticket

	h2_credit_send(&q, 8, 0, 5, []u8{0, 0x10, 0, 0})
	h2_server_outputs(s)
	testing.expect(t, later.pool_wait && !later.pool_kept, "stream 5 does not wait for a chunk again")
	testing.expect_value(t, later.pool_ticket, ticket)
	h2_credit_passes(&q, 6)
	octets, ended := h2_credit_received(&q, 5)
	testing.expectf(t, octets == H2_CREDIT_CHUNK && ended, "stream 5 received %v octets, end %v", octets, ended)
}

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

	other := H2_Tunnel_State {
		driver     = d,
		handle     = q.streams[1].handle,
		write_need = 10,
	}
	testing.expect_value(t, h2_tunnel_room(&other, true), 0)
	h2_credit_send(&q, 8, 0, 3, []u8{0, 0, 0, 99})
	testing.expect_value(t, h2_tunnel_room(&other, true), 100)
}

@(test)
h2_tunnel_keeps_its_pool_turn_across_a_credit_wait :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 65535, {false, true, true}, {H2_CREDIT_CHUNK, 2 * H2_CREDIT_CHUNK, H2_CREDIT_CHUNK}, 1)
	defer h2_credit_destroy(&q)
	s := q.s
	d := &s._driver
	d.hooks.owner, d.hooks.pool_admit = s, h2_server_pool_admit
	tunneled, first, second := q.streams[0], q.streams[1], q.streams[2]
	tunneled_store, second_store := tunneled.store, second.store
	defer tunneled.store = tunneled_store
	tunneled.exchange, tunneled.store = nil, nil
	state := H2_Tunnel_State {
		driver = d,
		handle = tunneled.handle,
		owner  = tunneled,
	}
	tunneled.tunnel = &state

	second.exchange, second.store = nil, nil
	h2_server_outputs(s)
	assert(http2.connection_flush(&d.engine, 1 << 20).error == nil)
	testing.expect(t, first.sent > 0, "stream 3 took no chunk")
	state.write_need = 100
	testing.expect_value(t, h2_tunnel_room(&state, true), 0)
	testing.expect(t, tunneled.pool_wait, "the tunnel does not wait for a chunk")
	ticket := tunneled.pool_ticket
	second.exchange, second.store = q.exchanges[2], second_store
	h2_server_ready(second)
	h2_server_outputs(s)
	testing.expect(t, second.pool_wait && second.pool_ticket > ticket, "stream 5 does not wait behind the tunnel")

	h2_credit_send(&q, 4, 0, 0, []u8{0, 4, 0, 0, 0, 0})
	h2_pool_drain(&d.engine, &q.peer, 1 << 30)
	h2_server_outputs(s)
	assert(http2.connection_flush(&d.engine, 1 << 20).error == nil)
	testing.expect(t, !tunneled.pool_wait && !tunneled.pool_woken && tunneled.pool_kept, "the tunnel lost its turn")
	testing.expect(t, second.sent > 0, "stream 5 did not get the chunk the tunnel could not take")
	testing.expect(t, first.pool_wait, "stream 3's second chunk does not wait")
	testing.expect_value(t, h2_tunnel_room(&state), 0)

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

@(test)
h2_driver_date_in_a_handler_reads_no_clock :: proc(t: ^testing.T) {
	d: H2_Driver
	d.passing = true
	d.clock = {at = 5 * i64(time.Second), epoch = 3}
	d.clock_last = d.clock
	_ = h2_driver_date(&d)
	kept := "Sun, 06 Nov 1994 08:49:37 GMT"
	copy(d.date.text[:], kept)
	h2_driver_forget_clock(&d)
	testing.expect_value(t, d.clock, Deadline{})
	testing.expect_value(t, h2_driver_date(&d), kept)
	testing.expect_value(t, d.clock, Deadline{})
}

@(test)
h2_server_sends_an_answers_head_once_as_it_is_given :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	s, st := o.s, o.st
	d := &s._driver
	assert(exchange_respond(o.x, {status = .OK, content_length = 2}) == nil)
	body := []u8{'h', 'i'}
	chunk, made := owned.copy_bounded(body, len(body), runtime.heap_allocator())
	assert(made == nil)
	assert(exchange_submit(o.x, &chunk) == .Accepted)
	assert(exchange_finish(o.x) == nil)
	head, _ := exchange_head(o.x)
	testing.expect(t, h2_server_send_head(s, st, head), "the head is queued")
	testing.expect(t, st.head_sent && st.answered, "marked sent")
	output, _ := http2.connection_stream_output(&d.engine, st.handle)
	testing.expect_value(t, output.frames, 1)
	testing.expect(t, !h2_server_send_head(s, st, head), "never twice")

	for _ in 0 ..< 4 {
		h2_server_outputs(s)
		_ = http2.connection_flush(&d.engine, 1 << 20)
		h2_pool_drain(&d.engine, &o.peer, 1 << 30)
	}
	heap := runtime.heap_allocator()
	frames := h2_wire_frames(o.peer.out[:], heap)
	defer delete(frames, heap)
	heads, data := 0, 0
	for frame in frames {
		if frame.stream == 1 && frame.kind == 1 {
			heads += 1
		}
		if frame.stream == 1 && frame.kind == 0 {
			data += 1
		}
	}
	testing.expect_value(t, heads, 1)
	testing.expect_value(t, data, 1)
}

H2_Test_Sink :: struct {
	handles: [128]http2.Stream_Handle,
	handle:  http2.Stream_Handle,
	opened:  int,
	server:  ^H2_Server,
}

h2_test_sink :: proc(user: rawptr, event: ^http2.Event_Payload) {
	k := cast(^H2_Test_Sink)user

	#partial switch value in event {
	case http2.Headers_Event:
		if at := (value.wire_stream_id - 1) / 2; at < len(k.handles) {
			k.handles[at] = value.stream
		}

		k.handle = value.stream
		k.opened += 1
	case http2.Reset_Event:
		if k.server != nil {
			assert(h2_server_event(k.server, event) == .Release)
		}
	}
}

h2_test_sink_attach :: proc(c: ^http2.Connection, k: ^H2_Test_Sink) {
	assert(http2.connection_sink(c, h2_test_sink, k) == nil)
}

H2_Refusal_Sink :: struct {
	server: ^H2_Server,
}

h2_refusal_sink :: proc(user: rawptr, event: ^http2.Event_Payload) {
	k := cast(^H2_Refusal_Sink)user
	_ = h2_server_event(k.server, event)
}

h2_refusal_server :: proc(r: ^Runtime, request_bytes: int, streams := 4, records := 0, waits := false) -> ^H2_Server {
	heap := runtime.heap_allocator()
	s := new(H2_Server, heap)
	s._self = s
	s._driver.runtime = r
	s._driver.allocator = heap
	s._driver.engine_ready = true
	s._driver.role = .Server
	s._driver.reap_max = 8
	limits := H2_SERVER_DEFAULT_LIMITS
	limits.streams = streams
	s._driver.limits = limits
	s._config.allocator = heap
	s._config.request_bytes = request_bytes
	s._config.body_timeout, s._config.response_timeout = time.Hour, time.Hour
	s._config.max_request_body_bytes = 1 << 20
	s._requests = make([]^H2_Server_Stream, 2 * streams, heap)
	s._driver.reap = make([]u32, 2 * streams, heap)
	h2_test_reserve(s)
	options := http2.Engine_Options {
		max_stream_capacity = 2 * streams,
		control_frame_bytes = 256,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
	}
	if waits {
		options.stream_gate = {admits = h2_server_admits, user = s}
		s._driver.hooks = {owner = s, refuses = h2_server_refuses}
	}
	config := http2.Config {
		role                    = .Server,
		limits                  = limits,
		initial_stream_capacity = records if records > 0 else 2 * streams,
	}
	assert(http2.connection_init(&s._driver.engine, config, options, heap) == nil)
	return s
}

h2_refusal_feed :: proc(s: ^H2_Server, wire: []u8, peer: ^H2_Pool_Peer) {
	at := 0
	for _ in 0 ..< 1000 {
		fed := http2.connection_feed(&s._driver.engine, wire[at:], 1 << 20)
		assert(fed.error == nil)
		at += fed.consumed
		h2_pool_drain(&s._driver.engine, peer, 1 << 30)
		if at == len(wire) && fed.status != .Yield {
			break
		}
	}
}

h2_refusal_server_free :: proc(s: ^H2_Server) {
	heap := runtime.heap_allocator()
	for st in s._requests {
		if st != nil {
			h2_server_free_stream(s, st)
		}
	}
	delete(s._requests, heap)
	delete(s._driver.reap, heap)
	assert(http2.connection_destroy(&s._driver.engine) == nil)
	h2_test_server_free(s, heap)
}

h2_refusal_resets :: proc(peer: ^H2_Pool_Peer) -> (stream: u32, code: u32, count: int) {
	at := 0
	for at + 9 <= len(peer.out) {
		b := peer.out[at:]
		n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
		if b[3] == 3 && n == 4 {
			stream = u32(b[5] & 0x7f) << 24 | u32(b[6]) << 16 | u32(b[7]) << 8 | u32(b[8])
			code = u32(b[9]) << 24 | u32(b[10]) << 16 | u32(b[11]) << 8 | u32(b[12])
			count += 1
		}
		at += 9 + n
	}
	return
}

@(test)
h2_server_refuses_a_stream_once_its_request_blocks_run_out :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	region, allocated := mem.alloc_bytes(2 * REQUEST_BLOCK_BYTES, budget.BLOCK_ALIGNMENT)
	assert(allocated == nil)
	defer pool_region_free(region)
	pool: budget.Block_Pool
	testing.expect_value(
		t,
		budget.block_pool_init_fixed(&pool, region, REQUEST_BLOCK_BYTES, 2, nil),
		budget.Allocator_Error.None,
	)
	defer budget.block_pool_destroy(&pool)
	s := h2_refusal_server(&r, 0)
	defer h2_refusal_server_free(s)
	s._blocks = &pool
	sink := H2_Refusal_Sink{s}
	assert(http2.connection_sink(&s._driver.engine, h2_refusal_sink, &sink) == nil)
	peer: H2_Pool_Peer
	peer.out.allocator, peer.inbox.allocator = runtime.heap_allocator(), runtime.heap_allocator()
	defer {
		delete(peer.out)
		delete(peer.inbox)
	}
	wire := make([dynamic]u8, runtime.heap_allocator())
	defer delete(wire)
	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, nil)
	get := H2_ONE_GET
	for id in ([3]u32{1, 3, 5}) {
		h2_pool_frame(&wire, 1, 5, id, get[:])
	}
	h2_refusal_feed(s, wire[:], &peer)

	held := 0
	for st in s._requests {
		if st != nil do held += 1
	}
	testing.expect_value(t, held, 2)
	testing.expect_value(t, budget.block_pool_out(&pool), 2)
	stream, code, count := h2_refusal_resets(&peer)
	testing.expect_value(t, count, 1)
	testing.expect_value(t, stream, u32(5))
	testing.expect_value(t, code, u32(http2.Error_Code.Refused_Stream))
}

H2_Whole_Trailers :: enum {
	None,
	Before,
	After,
}

H2_Whole :: struct {
	f:        H2_Sched,
	body:     []u8,
	trailers: H2_Whole_Trailers,
	error:    [4]Error,
	sent:     [4]bool,
	again:    [4][3]Error,
	ended:    [4]bool,
}

h2_whole_handler :: proc(s: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result {
	w := cast(^H2_Whole)user
	i := int(request.id._handle.stream_id - 1) / 2

	if request.closed {
		w.ended[i] = true
		return .Done
	}

	if w.sent[i] {
		return .Waiting
	}

	name := make([]u8, 3, context.temp_allocator)
	value := make([]u8, 1, context.temp_allocator)
	copy(name, "x-n")
	value[0] = u8('0' + i)
	trailers := []http.Header{{ "x-sum", "7" }}

	if w.trailers == .Before {
		assert(h2_respond_trailers(s, request.id, trailers) == nil)
	}

	headers := []http.Header{{ string(name), string(value) }}
	w.error[i] = h2_respond_bytes(s, request.id, .OK, w.body, headers)
	w.sent[i] = w.error[i] == nil

	if !w.sent[i] {
		return .Waiting
	}

	if w.trailers == .After {
		assert(h2_respond_trailers(s, request.id, trailers) == nil)
	}

	x: Exchange_Body
	assert(exchange_init(&x, .GET, {}, runtime.heap_allocator()) == nil)
	defer exchange_destroy(&x)
	assert(exchange_respond(&x, { status = .OK, content_length = 0 }) == nil)
	w.again[i][0] = h2_respond_bytes(s, request.id, .OK, nil, nil)
	w.again[i][1] = h2_respond(s, request.id, &x)
	tunnel: H2_Tunnel
	w.again[i][2] = h2_tunnel_accept(s, request.id, .OK, nil, &tunnel)
	mem.zero_slice(name)
	mem.zero_slice(value)
	return .Waiting
}

h2_whole_init :: proc(w: ^H2_Whole, streams, control_frames: int) {
	h2_sched_init(&w.f, streams, control_frames = control_frames)
	w.f.s._handler, w.f.s._user = h2_whole_handler, w
}

h2_whole_passes :: proc(f: ^H2_Sched) {
	for _ in 0 ..< 12 {
		h2_sched_pass(f)
		h2_pool_drain(&f.s._driver.engine, &f.peer, 1 << 30)
	}
}

h2_whole_check :: proc(t: ^testing.T, w: ^H2_Whole, streams: int, what: string) {
	frames := h2_wire_frames(w.f.peer.out[:], context.temp_allocator)

	for i in 0 ..< streams {
		heads, data, ends := 0, 0, 0
		same := true

		for frame in frames {
			if int(frame.stream) != 2 * i + 1 {
				continue
			}

			testing.expectf(t, ends == 0, "%s: a frame after the end of %d", what, i)

			switch frame.kind {
			case 0:
				testing.expectf(t, heads == 1, "%s: data outside of its place in %d", what, i)
				same = same && string(frame.payload) == string(w.body[data:][:len(frame.payload)])
				data += len(frame.payload)
			case 1:
				heads += 1
				testing.expectf(t, heads == 1 || data == len(w.body), "%s: trailers before the end", what)
			}

			if frame.kind <= 1 && frame.flags & 1 != 0 {
				ends += 1
			}
		}

		testing.expectf(t, w.error[i] == nil && w.ended[i], "%s: answer %d: %v, ended %v", what, i, w.error[i], w.ended[i])
		testing.expectf(t, data == len(w.body) && same, "%s: %d octets of %d", what, data, len(w.body))
		testing.expectf(t, heads == (1 if w.trailers == .None else 2), "%s: %d heads", what, heads)
		testing.expectf(t, ends == 1, "%s: %d ends", what, ends)

		for error in w.again[i] {
			testing.expectf(t, error == .Wrong_Phase, "%s: a second answer: %v", what, error)
		}
	}
}

@(test)
h2_server_sends_a_whole_answer_with_its_trailers :: proc(t: ^testing.T) {
	for size in ([4]int{0, 10, 5000, 70_000}) {
		for trailers in H2_Whole_Trailers {
			w: H2_Whole
			w.trailers = trailers
			w.body = make([]u8, size, context.temp_allocator)
			for &octet, i in w.body do octet = u8(i * 7 + i / 251)
			h2_whole_init(&w, 2, 0)
			defer h2_sched_destroy(&w.f)

			if size == 0 && trailers == .After {
				w.trailers = .Before
			}

			h2_sched_on_task(&w.f, h2_whole_passes)
			h2_whole_check(t, &w, 2, fmt.tprintf("%d octets, trailers %v", size, trailers))
		}
	}
}

@(test)
h2_server_keeps_the_head_of_an_answer_until_there_is_room_for_it :: proc(t: ^testing.T) {
	for size in ([3]int{0, 10, 9000}) {
		for trailers in H2_Whole_Trailers {
			w: H2_Whole
			w.trailers = trailers if size > 0 || trailers == .None else .Before
			w.body = make([]u8, size, context.temp_allocator)
			for &octet, i in w.body do octet = u8(i * 7 + i / 251)
			h2_whole_init(&w, 4, 2)
			defer h2_sched_destroy(&w.f)
			h2_sched_on_task(&w.f, proc(f: ^H2_Sched) {
				assert(h2_server_run_handlers(f.s))
			})
			kept := 0

			for st in h2_server_slots(w.f.s) {
				if st.head == nil {
					testing.expect(t, st.head_sent, "neither sent nor kept")
					continue
				}

				kept += 1
				testing.expect(t, !st.head_sent && !h2_server_unanswered(st))
				header := st.head.headers[0]
				testing.expect_value(t, header.name, "x-n")
				testing.expect_value(t, int(header.value[0] - '0'), int(st.handle.stream_id - 1) / 2)
			}

			testing.expectf(t, kept >= 1 && kept <= 3, "%d heads kept", kept)
			h2_sched_on_task(&w.f, h2_whole_passes)
			h2_whole_check(t, &w, 4, fmt.tprintf("%d octets, trailers %v", size, trailers))
		}
	}
}

@(test)
h2_server_refuses_an_answer_its_blocks_cannot_hold_and_takes_a_shorter_one :: proc(t: ^testing.T) {
	BLOCKS :: 32
	region, allocated := mem.alloc_bytes(BLOCKS * REQUEST_BLOCK_BYTES, budget.BLOCK_ALIGNMENT)
	assert(allocated == nil)
	defer pool_region_free(region)
	pool: budget.Block_Pool
	assert(budget.block_pool_init_fixed(&pool, region, REQUEST_BLOCK_BYTES, BLOCKS, nil) == .None)
	defer budget.block_pool_destroy(&pool)
	w: H2_Whole
	h2_whole_init(&w, 1, 0)
	defer h2_sched_destroy(&w.f)
	s := w.f.s
	st := h2_server_slots(s)[0]
	own := st.arena
	st.arena = {}
	assert(budget.arena_init(&st.arena, &pool, limit_bytes = 2 * REQUEST_BLOCK_BYTES, tally = &s._tally) == .None)
	defer {
		budget.arena_destroy(&st.arena)
		st.arena = own
	}
	_, reserved := budget.arena_alloc(&st.arena, 100)
	assert(reserved == nil)

	for blocks in ([2]int{BLOCKS, 20}) {
		w.body = make([]u8, blocks * REQUEST_BLOCK_BYTES, context.temp_allocator)
		h2_sched_on_task(&w.f, proc(f: ^H2_Sched) {
			_ = h2_whole_handler(f.s, &h2_server_slots(f.s)[0].request, f.s._user)
		})
		testing.expect_value(t, w.error[0], Error(.Capacity))
		testing.expect_value(t, budget.block_pool_out(&pool), 1)
		testing.expect(t, st.pieces == {} && h2_server_unanswered(st), "a refused answer left something")
	}

	w.body = w.body[:10]
	h2_sched_on_task(&w.f, proc(f: ^H2_Sched) {
		_ = h2_whole_handler(f.s, &h2_server_slots(f.s)[0].request, f.s._user)
	})
	testing.expect_value(t, w.error[0], nil)
	testing.expect(t, st.answered && budget.arena_pieces_left(st.pieces, max(int)) == 10)
	testing.expect_value(t, s._tally, budget.Block_Tally{ blocks = 2 })
}

H2_Refused_Head :: struct {
	exchanges: [2]Exchange_Body,
	refused:   Error,
	blocks:    [2]int,
	bound:     bool,
	error:     Error,
}

h2_refused_head_answers :: proc(f: ^H2_Sched) {
	s := f.s
	st := h2_server_slots(s)[0]
	answers := cast(^H2_Refused_Head)s._user
	value := make([]u8, 140, context.temp_allocator)
	for &octet in value do octet = 'a'
	many: [100]http.Header
	for &field in many do field = { "x-big", string(value) }
	headers := [2][]http.Header{ many[:], nil }

	for &x, i in answers.exchanges {
		assert(exchange_init(&x, .GET, {}, runtime.heap_allocator()) == nil)
		assert(exchange_respond(&x, {status = .OK, content_length = 5, headers = headers[i]}) == nil)
		chunk, copied := owned.copy_bounded(transmute([]u8)string("hello"), 5, runtime.heap_allocator())
		assert(copied == nil)
		assert(exchange_submit(&x, &chunk) == .Accepted)
	}

	answers.blocks[0] = s._tally.blocks
	answers.refused = h2_respond(s, st.request.id, &answers.exchanges[0])
	answers.blocks[1] = s._tally.blocks
	answers.bound = answers.exchanges[0]._store != nil
	answers.error = h2_respond(s, st.request.id, &answers.exchanges[1])
}

@(test)
h2_server_a_refused_head_leaves_nothing_of_its_body :: proc(t: ^testing.T) {
	w: H2_Whole
	h2_whole_init(&w, 1, 0)
	defer h2_sched_destroy(&w.f)
	answers: H2_Refused_Head
	defer for &x in answers.exchanges do exchange_destroy(&x)
	w.f.s._user = &answers
	h2_sched_on_task(&w.f, h2_refused_head_answers)
	testing.expect_value(t, answers.refused, Error(.Capacity))
	testing.expect_value(t, answers.blocks[1], answers.blocks[0])
	testing.expect(t, !answers.bound, "a refused answer still has a store")
	testing.expect_value(t, answers.error, nil)
	testing.expect(t, answers.exchanges[1]._store != nil && h2_server_slots(w.f.s)[0].store != nil)
	h2_server_close(w.f.s, h2_server_slots(w.f.s)[0], true)
}

h2_share_handler :: proc(_: ^H2_Server, request: ^H2_Request, _: rawptr) -> Resume_Result {
	return .Done if request.closed else .Waiting
}

@(test)
h2_server_that_holds_more_than_is_left_resets_its_newest_requests :: proc(t: ^testing.T) {
	OPEN :: 24
	BLOCKS :: 160
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	region, allocated := mem.alloc_bytes(BLOCKS * REQUEST_BLOCK_BYTES, budget.BLOCK_ALIGNMENT)
	assert(allocated == nil)
	defer pool_region_free(region)
	pool: budget.Block_Pool
	assert(budget.block_pool_init_fixed(&pool, region, REQUEST_BLOCK_BYTES, BLOCKS, nil) == .None)
	defer budget.block_pool_destroy(&pool)
	s := h2_refusal_server(&r, 0, OPEN)
	defer h2_refusal_server_free(s)
	s._blocks, s._handler = &pool, h2_share_handler
	sink := H2_Refusal_Sink{s}
	assert(http2.connection_sink(&s._driver.engine, h2_refusal_sink, &sink) == nil)
	peer: H2_Pool_Peer
	peer.out.allocator, peer.inbox.allocator = runtime.heap_allocator(), runtime.heap_allocator()
	defer {
		delete(peer.out)
		delete(peer.inbox)
	}
	wire := make([dynamic]u8, runtime.heap_allocator())
	defer delete(wire)
	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, nil)
	get := H2_ONE_GET

	for i in 0 ..< OPEN - 1 {
		h2_pool_frame(&wire, 1, 5, u32(2 * i + 1), get[:])
	}

	h2_refusal_feed(s, wire[:], &peer)
	testing.expect_value(t, s._tally, budget.Block_Tally{ blocks = OPEN - 1 })
	testing.expect(t, h2_server_run_handlers(s), "the handlers did not run")
	clear(&wire)
	h2_pool_frame(&wire, 1, 5, 2 * OPEN - 1, get[:])
	h2_refusal_feed(s, wire[:], &peer)
	testing.expect_value(t, s._tally, budget.Block_Tally{ blocks = OPEN })
	testing.expect(t, !h2_server_requests_fit(s), "there is memory enough for all")

	others: budget.Arena
	assert(budget.arena_init(&others, &pool) == .None)
	defer budget.arena_destroy(&others)

	for budget.block_tally_left(&pool) > OPEN - 6 {
		_, failed := budget.arena_alloc(&others, 4000)
		assert(failed == nil)
	}

	testing.expect(t, !h2_server_requests_fit(s), "it has a second to finish")
	r.started._nsec -= i64(H2_FIT_PERIOD) - i64(time.Millisecond)
	testing.expect(t, !h2_server_requests_fit(s), "its second is not over yet")
	r.started._nsec -= i64(time.Millisecond)
	testing.expect(t, h2_server_requests_fit(s), "it kept more than is left")
	testing.expect_value(t, s._tally, budget.Block_Tally{ blocks = OPEN })
	testing.expect(t, !h2_server_requests_fit(s), "it did not count what is on its way back")
	testing.expect(t, h2_server_run_handlers(s), "the handlers were not told")
	testing.expect_value(t, s._tally, budget.Block_Tally{ blocks = OPEN - 3 })
	testing.expect_value(t, budget.block_tally_left(&pool), OPEN - 3)
	testing.expect(t, !h2_server_requests_fit(s))

	h2_pool_drain(&s._driver.engine, &peer, 1 << 30)
	codes := h2_refusal_codes(peer.out[:], 2 * OPEN)
	defer delete(codes)

	for i in 0 ..< OPEN {
		want := u32(http2.Error_Code.Cancel) if i >= OPEN - 3 else 0
		if i == OPEN - 1 do want = u32(http2.Error_Code.Refused_Stream)
		testing.expectf(t, codes[2 * i + 1] == want, "stream %d: %v, not %v", 2 * i + 1, codes[2 * i + 1], want)
	}

	for budget.block_pool_reach(&pool) > 0 {
		_, failed := budget.arena_alloc(&others, 4000)
		assert(failed == nil)
	}

	testing.expect(t, !h2_server_requests_fit(s), "its second began when it had enough")
	r.started._nsec -= i64(H2_FIT_PERIOD)
	testing.expect(t, h2_server_requests_fit(s))
	testing.expect(t, h2_server_run_handlers(s))
	testing.expect_value(t, s._tally, budget.Block_Tally{ blocks = budget.BLOCK_TALLY_KEPT.blocks })
	testing.expect(t, !h2_server_requests_fit(s), "it may keep nine requests' worth")
}

@(test)
h2_server_tells_a_request_whose_body_found_no_memory :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	s := h2_refusal_server(&r, 0)
	defer h2_refusal_server_free(s)
	d := &s._driver
	d.refill_at, s._handler = deadline_after(&r, 0), h2_share_handler
	d.hooks = { owner = s, event = h2_server_event, unstored = h2_server_unstored }
	sink := H2_Refusal_Sink{s}
	assert(http2.connection_sink(&d.engine, h2_refusal_sink, &sink) == nil)
	peer: H2_Pool_Peer
	peer.out.allocator, peer.inbox.allocator = runtime.heap_allocator(), runtime.heap_allocator()
	defer {
		delete(peer.out)
		delete(peer.inbox)
	}
	wire := make([dynamic]u8, runtime.heap_allocator())
	defer delete(wire)
	post := [6]u8{0x83, 0x87, 0x84, 0x41, 0x01, 'a'}
	get := H2_ONE_GET
	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, nil)
	h2_pool_frame(&wire, 1, 4, 1, post[:])
	h2_refusal_feed(s, wire[:], &peer)
	testing.expect(t, h2_server_run_handlers(s), "the first handler did not run")

	clear(&wire)
	body: [100]u8
	h2_pool_frame(&wire, 1, 4, 3, post[:])
	h2_pool_frame(&wire, 0, 0, 1, body[:])
	h2_pool_frame(&wire, 0, 1, 3, body[:])
	h2_pool_frame(&wire, 1, 5, 5, get[:])
	ingress: [512]u8
	first := 9 + len(post) + 9
	d.ingress, d.ingress_len = ingress[:], copy(ingress[:], wire[:first])
	memory := &d.engine._state._stream_allocator
	kept := memory^
	memory^ = { coding_test_refusing_allocator, nil }
	rounds := 0
	for h2_driver_feed(d) && rounds < 100 do rounds += 1
	testing.expect_value(t, d.ingress_len, 0)
	d.ingress_len = copy(ingress[:], wire[first:])
	for h2_driver_feed(d) && rounds < 100 do rounds += 1
	memory^ = kept

	testing.expect(t, rounds < 100, "the driver asks for the same memory again and again")
	testing.expect(t, !d.failed && d.ingress_len == 0, "the connection ended")
	for id, i in ([3]u32{1, 3, 5}) {
		st := h2_server_slots(s)[i]
		testing.expect_value(t, st.handle.stream_id, id)
		testing.expectf(t, st.request.closed == (id != 5), "stream %d: closed is %v", id, st.request.closed)
		if id != 5 do testing.expect_value(t, h2_server_closed(st), Error(mem.Allocator_Error.Out_Of_Memory))
	}

	h2_pool_drain(&d.engine, &peer, 1 << 30)
	codes := h2_refusal_codes(peer.out[:], 6)
	defer delete(codes)
	testing.expect_value(t, codes[1], u32(http2.Error_Code.Cancel))
	testing.expect_value(t, codes[3], u32(http2.Error_Code.Refused_Stream))
	testing.expect_value(t, codes[5], 0)
}

H2_Burst_Case :: struct {
	requests: int,
	memory:   bool,
	work:     int,
	taken:    int,
	open:     int,
	refused:  int,
}

@(test)
h2_driver_one_feed_takes_a_burst_of_requests :: proc(t: ^testing.T) {
	bursts := [?]H2_Burst_Case {
		{8, true, 32_768, 8, 8, 0},
		{8, false, 32_768, 8, 1, 7},
		{8, false, 60, 2, 1, 0},
		{H2_BATCH_REQUESTS + 8, true, 32_768, H2_BATCH_REQUESTS + 1, H2_BATCH_REQUESTS, 0},
	}

	for burst in bursts {
		h2_burst_case(t, burst)
	}
}

H2_Burst :: struct {
	r:       Runtime,
	s:       ^H2_Server,
	sink:    H2_Refusal_Sink,
	peer:    H2_Pool_Peer,
	ingress: [1024]u8,
	octets:  int,
}

h2_burst_make :: proc(requests: int, records := 1) -> ^H2_Burst {
	heap := runtime.heap_allocator()
	b := new(H2_Burst, heap)
	assert(init(&b.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	b.s = h2_refusal_server(&b.r, 0, requests, records)
	b.sink = {b.s}
	d := &b.s._driver
	d.refill_at = deadline_after(&b.r, 0)
	assert(http2.connection_sink(&d.engine, h2_refusal_sink, &b.sink) == nil)
	b.peer.out.allocator, b.peer.inbox.allocator = heap, heap
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, nil)
	h2_refusal_feed(b.s, wire[:], &b.peer)
	clear(&wire)
	get := H2_ONE_GET
	for i in 0 ..< requests do h2_pool_frame(&wire, 1, 5, u32(2 * i + 1), get[:])
	d.ingress, d.ingress_len = b.ingress[:], copy(b.ingress[:], wire[:])
	assert(d.ingress_len == len(wire))
	b.octets = len(wire)
	return b
}

h2_burst_free :: proc(b: ^H2_Burst) {
	h2_refusal_server_free(b.s)
	delete(b.peer.out)
	delete(b.peer.inbox)
	assert(destroy(&b.r) == nil)
	free(b, runtime.heap_allocator())
}

h2_burst_case :: proc(t: ^testing.T, burst: H2_Burst_Case) {
	b := h2_burst_make(burst.requests)
	defer h2_burst_free(b)
	s, d := b.s, &b.s._driver
	d.limits.work_per_feed = burst.work
	memory := &d.engine._state._streams._allocator
	kept := memory^
	if !burst.memory do memory^ = { coding_test_refusing_allocator, nil }
	fed := h2_driver_feed(d)
	memory^ = kept

	frame := b.octets / burst.requests
	testing.expectf(t, fed && !d.failed, "%v: the feed moved nothing", burst)
	testing.expectf(t, (b.octets - d.ingress_len) / frame == burst.taken, "%v: %d octets of %d are left", burst, d.ingress_len, b.octets)
	h2_pool_drain(&d.engine, &b.peer, 1 << 30)
	codes := h2_refusal_codes(b.peer.out[:], 2 * burst.requests)
	defer delete(codes)
	refused := 0
	for code in codes do if code == u32(http2.Error_Code.Refused_Stream) do refused += 1
	testing.expectf(t, refused == burst.refused, "%v: %d are refused", burst, refused)
	testing.expectf(t, len(h2_server_slots(s)) == burst.open, "%v: %d are open", burst, len(h2_server_slots(s)))

	if burst.memory {
		_ = h2_driver_feed(d)
		testing.expectf(t, d.ingress_len == 0, "%v: the next feed leaves %d octets", burst, d.ingress_len)
	}
}

@(test)
h2_driver_a_feed_that_grows_its_records_does_no_more_than_one_that_need_not :: proc(t: ^testing.T) {
	for work in 1 ..= 400 {
		taken: [2]int

		for records, i in ([2]int{1, 24}) {
			b := h2_burst_make(12, records)
			defer h2_burst_free(b)
			d := &b.s._driver
			d.limits.work_per_feed = work
			_ = h2_driver_feed(d)
			taken[i] = b.octets - d.ingress_len
		}

		testing.expectf(t, taken[0] <= taken[1], "%d units of work: %d octets, %d", work, taken[0], taken[1])
	}
}

H2_WAITING_BLOCKS :: 2 * H2_REQUEST_BLOCKS

H2_Waiting :: struct {
	r:       Runtime,
	region:  []u8,
	pool:    budget.Block_Pool,
	blocks:  [H2_WAITING_BLOCKS][^]u8,
	taken:   int,
	s:       ^H2_Server,
	sink:    H2_Refusal_Sink,
	peer:    H2_Pool_Peer,
	ingress: [512]u8,
}

h2_waiting_make :: proc(requests: ..u32) -> ^H2_Waiting {
	heap := runtime.heap_allocator()
	w := new(H2_Waiting, heap)
	assert(init(&w.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	region, allocated := mem.alloc_bytes(H2_WAITING_BLOCKS * REQUEST_BLOCK_BYTES, budget.BLOCK_ALIGNMENT)
	assert(allocated == nil)
	w.region = region
	assert(budget.block_pool_init_fixed(&w.pool, region, REQUEST_BLOCK_BYTES, H2_WAITING_BLOCKS, nil) == .None)
	w.s = h2_refusal_server(&w.r, 0, waits = true)
	w.s._blocks, w.s._handler = &w.pool, h2_share_handler
	w.sink = {w.s}
	d := &w.s._driver
	d.refill_at = deadline_after(&w.r, 0)
	assert(http2.connection_sink(&d.engine, h2_refusal_sink, &w.sink) == nil)
	w.peer.out.allocator, w.peer.inbox.allocator = heap, heap
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, nil)
	h2_refusal_feed(w.s, wire[:], &w.peer)
	h2_waiting_take(w, len(w.blocks))
	h2_waiting_ask(w, 5, ..requests)
	return w
}

h2_waiting_free :: proc(w: ^H2_Waiting) {
	h2_refusal_server_free(w.s)
	h2_waiting_give(w, w.taken)
	budget.block_pool_destroy(&w.pool)
	pool_region_free(w.region)
	delete(w.peer.out)
	delete(w.peer.inbox)
	assert(destroy(&w.r) == nil)
	free(w, runtime.heap_allocator())
}

h2_waiting_take :: proc(w: ^H2_Waiting, count: int) {
	assert(budget.block_take_all(&w.pool, w.blocks[w.taken:][:count]) == nil)
	w.taken += count
}

h2_waiting_give :: proc(w: ^H2_Waiting, count: int) {
	for _ in 0 ..< count {
		w.taken -= 1
		budget.block_give(&w.pool, w.blocks[w.taken])
	}
}

h2_waiting_ask :: proc(w: ^H2_Waiting, flags: u8, requests: ..u32) {
	d := &w.s._driver
	wire := make([dynamic]u8, runtime.heap_allocator())
	defer delete(wire)
	get := H2_ONE_GET
	for id in requests do h2_pool_frame(&wire, 1, flags, id, get[:])
	d.ingress = w.ingress[:]
	d.ingress_len += copy(d.ingress[d.ingress_len:], wire[:])
}

h2_waiting_expect :: proc(
	t: ^testing.T,
	w: ^H2_Waiting,
	waits: bool,
	open, refused: int,
	loc := #caller_location,
) {
	d := &w.s._driver
	h2_pool_drain(&d.engine, &w.peer, 1 << 30)
	_, code, resets := h2_refusal_resets(&w.peer)
	held := 0
	for st in h2_server_slots(w.s) do if st != nil do held += 1
	testing.expect_value(t, d.request_waits, waits, loc = loc)
	testing.expect_value(t, held, open, loc = loc)
	testing.expect_value(t, resets, refused, loc = loc)
	testing.expect(t, resets == 0 || code == u32(http2.Error_Code.Refused_Stream), loc = loc)
	testing.expect(t, (d.ingress_len == 0) == !waits, "input is left only while a request waits", loc = loc)
	testing.expect(t, waits || !d.wait_over && d.wait_until == {}, "a wait that is over left a trace", loc = loc)
}

h2_waiting_pass :: proc(w: ^H2_Waiting) -> bool {
	fed := h2_driver_feed(&w.s._driver)
	over := h2_server_wait_begin(w.s)
	handled := h2_server_run_handlers(w.s)
	h2_driver_buffer_settle(&w.s._driver)
	return fed || over || handled
}

h2_waiting_advance :: proc(w: ^H2_Waiting, d: time.Duration) {
	w.r.started._nsec -= i64(d)
}

@(test)
h2_driver_one_feed_takes_no_more_than_its_work :: proc(t: ^testing.T) {
	for work in 1 ..= 128 {
		w := h2_waiting_make(1, 3, 5, 7)
		defer h2_waiting_free(w)
		d := &w.s._driver
		d.limits.work_per_feed = work
		d.wait_until = h2_driver_after(d, 0)
		h2_waiting_advance(w, time.Millisecond)
		octets := d.ingress_len
		_ = h2_driver_feed(d)
		taken := octets - d.ingress_len
		testing.expectf(t, taken > 0 && taken <= work, "%d octets for %d units of work", taken, work)
	}
}

@(test)
h2_server_a_request_waits_until_there_is_memory_for_it :: proc(t: ^testing.T) {
	w := h2_waiting_make(1, 3)
	defer h2_waiting_free(w)

	_ = h2_waiting_pass(w)
	h2_waiting_expect(t, w, true, 0, 0)
	h2_waiting_advance(w, H2_REQUEST_WAIT - 200 * time.Millisecond)
	_ = h2_waiting_pass(w)
	h2_waiting_expect(t, w, true, 0, 0)

	h2_waiting_give(w, H2_REQUEST_BLOCKS - 1)
	_ = h2_waiting_pass(w)
	h2_waiting_expect(t, w, true, 0, 0)
	h2_waiting_give(w, 1)
	testing.expect(t, h2_waiting_pass(w), "a request that is served moves the connection on")
	h2_waiting_expect(t, w, true, 1, 0)
	h2_waiting_advance(w, H2_REQUEST_WAIT - 200 * time.Millisecond)
	_ = h2_waiting_pass(w)
	h2_waiting_expect(t, w, true, 1, 0)

	h2_waiting_give(w, 1)
	_ = h2_waiting_pass(w)
	h2_waiting_expect(t, w, false, 2, 0)
}

@(test)
h2_server_a_burst_leaves_room_for_the_answers_of_its_requests :: proc(t: ^testing.T) {
	for first in ([2]u8{5, 4}) {
		w := h2_waiting_make()
		defer h2_waiting_free(w)
		d := &w.s._driver
		h2_waiting_give(w, H2_WAITING_BLOCKS)
		h2_waiting_ask(w, first, 1)
		h2_waiting_ask(w, 5, 3, 5)

		for open in 1 ..= 3 {
			_ = h2_driver_feed(d)
			testing.expect(t, !h2_server_wait_begin(w.s) && d.wait_until == {}, "it waits before its handlers had their turn")
			h2_waiting_expect(t, w, open < 3, open, 0)
			_ = h2_server_run_handlers(w.s)
		}
	}
}

@(test)
h2_server_requests_that_find_no_memory_in_time_are_refused_together :: proc(t: ^testing.T) {
	for work in ([2]int{32_768, 24}) {
		w := h2_waiting_make(1, 3, 5)
		defer h2_waiting_free(w)
		d := &w.s._driver

		for round in 0 ..< 2 {
			d.limits.work_per_feed = 32_768
			_ = h2_waiting_pass(w)
			h2_waiting_expect(t, w, true, 0, 3 * round)
			h2_waiting_advance(w, H2_REQUEST_WAIT + time.Millisecond)
			d.limits.work_per_feed = work
			for step := 0; d.ingress_len > 0 && step < 100; step += 1 {
				_ = h2_waiting_pass(w)
				testing.expect(t, !d.request_waits, "the wait began again within one burst")
			}

			_ = h2_waiting_pass(w)
			h2_waiting_expect(t, w, false, 0, 3 * round + 3)
			h2_waiting_ask(w, 5, 7, 9, 11)
		}
	}
}

@(test)
h2_server_a_request_takes_what_is_left_once_its_wait_is_over :: proc(t: ^testing.T) {
	w := h2_waiting_make(1, 3)
	defer h2_waiting_free(w)
	h2_waiting_give(w, 1)
	_ = h2_waiting_pass(w)
	h2_waiting_expect(t, w, true, 0, 0)
	h2_waiting_advance(w, H2_REQUEST_WAIT + time.Millisecond)
	_ = h2_waiting_pass(w)
	h2_waiting_expect(t, w, false, 1, 1)
}

@(test)
h2_server_a_waiting_request_wakes_its_connection_soon :: proc(t: ^testing.T) {
	w := h2_waiting_make(1)
	defer h2_waiting_free(w)
	testing.expect_value(t, h2_server_next_deadline(w.s), Deadline{})
	_ = h2_waiting_pass(w)
	now := deadline_after(&w.r, 0).at
	wake := h2_server_next_deadline(w.s).at
	testing.expectf(t, wake > now && wake <= now + i64(EXCHANGE_STORE_RETRY) + i64(time.Second), "in %v", time.Duration(wake - now))
}

@(test)
h2_server_a_waiting_request_wakes_a_connection_above_its_part_seldom :: proc(t: ^testing.T) {
	w := h2_waiting_make(1)
	defer h2_waiting_free(w)
	d := &w.s._driver
	_ = h2_waiting_pass(w)
	testing.expect(t, d.request_waits)
	budget.block_tally_add(&w.s._tally, false, budget.BLOCK_TALLY_KEPT.blocks + 1)
	defer budget.block_tally_add(&w.s._tally, false, -budget.BLOCK_TALLY_KEPT.blocks - 1)
	tick := h2_server_next_deadline(w.s)
	testing.expect_value(t, tick.at % i64(H2_FIT_PERIOD), 0)

	d.wait_until = { at = tick.at - 1, epoch = tick.epoch }
	testing.expect_value(t, h2_server_next_deadline(w.s), d.wait_until)
}

@(test)
h2_server_a_request_waits_only_while_its_client_owes_nothing :: proc(t: ^testing.T) {
	Owing :: struct {
		whole, over, waits: bool,
	}
	owed := [?]Owing {
		{whole = true, waits = true},
		{whole = false, waits = false},
		{whole = false, over = true, waits = true},
	}

	for owing in owed {
		w := h2_waiting_make()
		defer h2_waiting_free(w)
		h2_waiting_give(w, H2_REQUEST_BLOCKS)
		h2_waiting_ask(w, 5 if owing.whole else 4, 1)
		_ = h2_waiting_pass(w)
		h2_waiting_expect(t, w, false, 1, 0)
		w.s._requests[0].request.closed = owing.over
		h2_waiting_take(w, H2_REQUEST_BLOCKS - 1)
		h2_waiting_ask(w, 5, 3)
		_ = h2_waiting_pass(w)
		h2_waiting_expect(t, w, owing.waits, 1, 0 if owing.waits else 1)
	}
}

@(test)
h2_server_an_answer_without_window_awaits_its_client :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 0, {false, true, true})
	defer h2_credit_destroy(&q)
	testing.expect(t, !h2_server_awaits_client(q.s), "answers that nobody has tried to send")
	h2_credit_passes(&q, 4)
	testing.expect_value(t, q.streams[0].credit, H2_Server_Credit.Stream)
	testing.expect(t, h2_server_awaits_client(q.s), "an answer waits for the window of its stream")
	h2_credit_send(&q, 8, 0, 1, []u8{0, 0x10, 0, 0})
	h2_credit_passes(&q, 4)
	testing.expect(t, !h2_server_awaits_client(q.s), "every answer is sent")
}

@(test)
h2_server_a_queued_answer_without_window_awaits_its_client :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 65535, {false, false, false})
	defer h2_credit_destroy(&q)
	s := q.s
	window := &s._driver.engine._state._inbound._send_window
	kept := window^
	h2_server_outputs(s)
	output, _ := http2.connection_stream_output(&s._driver.engine, q.streams[0].handle)
	testing.expect(t, output.chunks > 0 && q.streams[0].credit == .None, "the engine holds the answer")
	testing.expect(t, !h2_server_awaits_client(s), "there is window for it")
	window^ = 0
	testing.expect(t, h2_server_awaits_client(s), "it waits for the window of the connection")
	window^ = kept
}

H2_Held :: struct {
	using waiting:  ^H2_Waiting,
	gauge:          Load_Gauge,
	records:        TLS_Record_Pool,
	shard:          ^budget.Block_Pool,
	loan:           [4 * TLS_UNIT_RECORDS][^]u8,
	lent:           int,
	source:         TLS_Record_Source,
	tls:            Stream_TLS,
	stream:         Stream,
	buffers:        budget.Block_Pool,
	regions:        [2][]u8,
	saved:          u32,
}

h2_held_make :: proc(t: ^testing.T, rest, records_left: int, arrived := max(int)) -> ^H2_Held {
	h := new(H2_Held, runtime.heap_allocator())
	h.waiting = h2_waiting_make()
	h.regions[0] = tls_records_test_pool(t, &h.records, &h.gauge, len(h.loan), 1)
	h.saved = rt._worker_number
	rt._worker_number = 1
	h.stream._tls = &h.tls
	h.tls.records = tls_record_source_init(&h.source, &h.records, context.allocator)
	h.source.settles = true
	d := &h.s._driver
	bytes := h2_buffer_bytes(d.limits)
	region, allocated := mem.alloc_bytes(bytes, budget.BLOCK_ALIGNMENT)
	assert(allocated == nil)
	h.regions[1] = region
	assert(budget.block_pool_init_fixed(&h.buffers, region, bytes, 1, nil) == .None)
	d.stream, d.buffers = &h.stream, &h.buffers
	d.buffer_waiter.wake = proc(user: rawptr) -> bool { return true }
	d.ingress_lazy, d.ingress_bytes = true, H2_DEFAULT_INGRESS
	d.ingress = nil
	assert(h2_driver_buffer_ready(d) && h2_driver_ingress_take(d))
	wire := make([dynamic]u8, runtime.heap_allocator())
	defer delete(wire)
	get := H2_ONE_GET
	for id in ([3]u32{1, 3, 5}) do h2_pool_frame(&wire, 1, 5, id, get[:])
	assert(rest >= len(wire))
	for len(wire) < rest do h2_pool_frame(&wire, 0xee, 0, 0, make([]u8, min(rest - len(wire) - 9, 8192), context.temp_allocator))
	assert(len(wire) == rest)
	d.ingress_len = copy(d.ingress, wire[:min(arrived, len(wire))])
	d.ingress_seen = d.ingress_len
	h2_held_settle(h)
	h.shard = tls_record_shard(&h.records, 1, TLS_RECORD_BYTES)
	h.lent = budget.block_pool_reach(h.shard) - records_left
	assert(budget.block_take_all(h.shard, h.loan[:h.lent]) == nil)
	return h
}

h2_held_settle :: proc(h: ^H2_Held) {
	tls_record_source_settle(&h.source, false, waits = h.s._driver.request_waits)
}

h2_held_free :: proc(h: ^H2_Held) {
	d := &h.s._driver
	h2_driver_ingress_give(d)
	h2_driver_buffer_end(d)
	d.stream, d.buffers, d.ingress_lazy = nil, nil, false
	h2_held_settle(h)
	tls_record_source_end(&h.source)
	for block in h.loan[:h.lent] do budget.block_give(h.shard, block)
	budget.block_pool_destroy(&h.buffers)
	tls_record_pool_destroy(&h.records)
	for region in h.regions do pool_region_free(region)
	rt._worker_number = h.saved
	h2_waiting_free(h.waiting)
	free(h, runtime.heap_allocator())
}

@(test)
h2_server_a_waiting_request_holds_as_little_as_it_can :: proc(t: ^testing.T) {
	Case :: struct {
		rest:                         int,
		memory, ample, waits, record: bool,
	}
	few, most := 45, REQUEST_BLOCK_BYTES - 80 + http2.FRAME_HEADER_SIZE
	cases := [?]Case {
		{few, true, true, true, false},
		{few, true, false, true, false},
		{few, false, true, true, true},
		{few, false, false, false, false},
		{most, true, true, true, false},
		{most, true, false, true, false},
		{most + 1, true, true, true, true},
		{most + 1, true, false, false, false},
	}

	for c in cases {
		quarter := 4 * TLS_UNIT_RECORDS / 4
		h := h2_held_make(t, c.rest, quarter if c.ample else quarter - 1)
		defer h2_held_free(h)
		d := &h.s._driver
		testing.expect_value(t, h2_driver_records_ample(d), c.ample)
		kept := d.allocator
		if !c.memory do d.allocator = { coding_test_refusing_allocator, nil }
		_ = h2_driver_feed(d)
		over := h2_server_wait_begin(h.s)
		testing.expectf(t, over == !c.waits, "%v: the wait is over at once: %v", c, over)
		for _ in 0 ..< 2 do _ = h2_waiting_pass(h.waiting)
		d.allocator = kept
		h2_held_settle(h)
		testing.expectf(t, d.request_waits == c.waits, "%v: waits %v", c, d.request_waits)
		testing.expectf(t, h2_driver_wants_input(d) == !c.waits, "%v: asks for more input", c)
		testing.expectf(t, h.source.unit_size == int(c.record), "%v: holds %d records", c, h.source.unit_size)
		testing.expectf(t, d.buffer == nil && h.buffers.spares == 1, "%v: holds the buffer for its frames", c)
		h2_waiting_give(h.waiting, h.taken)
		for step := 0; d.ingress_len > 0 && step < 10; step += 1 do _ = h2_waiting_pass(h.waiting)
		h2_waiting_expect(t, h.waiting, false, 3 if c.waits else 0, 0 if c.waits else 3)
		testing.expectf(t, d.ingress == nil && !d.ingress_kept, "%v: the input is not given back", c)
	}
}

@(test)
h2_server_a_request_waits_from_the_moment_it_is_there :: proc(t: ^testing.T) {
	h := h2_held_make(t, 45, 6, arrived = http2.FRAME_HEADER_SIZE)
	defer h2_held_free(h)
	d := &h.s._driver
	for _ in 0 ..< 2 do _ = h2_waiting_pass(h.waiting)
	testing.expect(t, !d.request_waits && d.wait_until == {}, "a frame waits before all of it is there")
	testing.expect(t, d.ingress == nil && !d.ingress_kept, "it keeps an input of nothing")

	assert(h2_driver_buffer_ready(d) && h2_driver_ingress_take(d))
	get := H2_ONE_GET
	d.ingress_len = copy(d.ingress, get[:])
	d.ingress_seen = d.ingress_len
	_ = h2_waiting_pass(h.waiting)
	h2_waiting_expect(t, h.waiting, true, 0, 0)
	testing.expect(t, d.ingress_kept && d.ingress_len == len(get), "it does not keep the rest of its frame")
	h2_waiting_give(h.waiting, h.taken)
	for step := 0; d.ingress_len > 0 && step < 10; step += 1 do _ = h2_waiting_pass(h.waiting)
	h2_waiting_expect(t, h.waiting, false, 1, 0)
}

@(test)
h2_server_a_connection_keeps_its_buffer_between_the_parts_of_a_burst :: proc(t: ^testing.T) {
	h := h2_held_make(t, 45, 6)
	defer h2_held_free(h)
	h2_waiting_give(h.waiting, h.taken)

	for open in 1 ..= 3 {
		_ = h2_waiting_pass(h.waiting)
		h2_waiting_expect(t, h.waiting, open < 3, open, 0)
		testing.expect_value(t, h.s._driver.buffer != nil, open < 3)
	}
}

@(test)
h2_server_a_waiting_request_takes_a_buffer_again_before_it_goes_on :: proc(t: ^testing.T) {
	h := h2_held_make(t, 45, 6)
	defer h2_held_free(h)
	d := &h.s._driver
	_ = h2_waiting_pass(h.waiting)
	h2_waiting_expect(t, h.waiting, true, 0, 0)
	testing.expect(t, !h2_driver_read(d), "it reads more while a request waits")
	h2_waiting_give(h.waiting, h.taken)
	block, taken := budget.block_take(&h.buffers)
	assert(taken == nil)
	_ = h2_waiting_pass(h.waiting)
	h2_waiting_expect(t, h.waiting, true, 0, 0)
	testing.expect(t, d.buffer_waits, "it does not wait for a buffer")
	testing.expect(t, !d.fed, "a feed without a buffer counts as one")
	budget.block_give(&h.buffers, block)
	for step := 0; d.ingress_len > 0 && step < 10; step += 1 do _ = h2_waiting_pass(h.waiting)
	h2_waiting_expect(t, h.waiting, false, 3, 0)
	testing.expect(t, d.buffer == nil && !d.buffer_waits, "the buffer is not given back")
}

@(test)
h2_driver_a_write_that_found_no_memory_ends_its_connection :: proc(t: ^testing.T) {
	Lost :: struct {
		error: Error,
		ends:  bool,
	}
	losses := [?]Lost {
		{mem.Allocator_Error.Out_Of_Memory, true},
		{budget.Scope_Error.Closed, true},
		{net.TCP_Send_Error.Connection_Closed, false},
	}

	for loss in losses {
		w := h2_waiting_make()
		defer h2_waiting_free(w)
		d := &w.s._driver
		d.close_timeout = 5 * time.Second
		h2_driver_write_lost(d, loss.error)
		testing.expectf(t, d.error == loss.error, "%v: %v is told", loss, d.error)
		testing.expectf(t, h2_driver_finished(d) == loss.ends, "%v: finished is not %v", loss, loss.ends)
		testing.expectf(t, (d.close_deadline == {}) == loss.ends, "%v: closes at %v", loss, d.close_deadline)
		testing.expectf(t, h2_driver_abortive(d), "%v: a polite end", loss)
	}
}

@(test)
h2_driver_a_burst_takes_the_records_of_closed_requests :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer assert(destroy(&r) == nil)
	s := h2_refusal_server(&r, 0, 1)
	defer h2_refusal_server_free(s)
	d := &s._driver
	d.refill_at = deadline_after(&r, 0)
	sink := H2_Refusal_Sink{s}
	assert(http2.connection_sink(&d.engine, h2_refusal_sink, &sink) == nil)
	stats, _ := http2.connection_stats(&d.engine)
	testing.expect_value(t, stats.max_stream_capacity, 2)
	wire := make([dynamic]u8, runtime.heap_allocator())
	defer delete(wire)
	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, nil)
	get := H2_ONE_GET
	for id in ([3]u32{1, 3, 5}) {
		h2_pool_frame(&wire, 1, 5, id, get[:])
		if id < 5 do h2_pool_frame(&wire, 3, 0, id, []u8{0, 0, 0, 8})
	}
	ingress: [512]u8
	d.ingress, d.ingress_len = ingress[:], copy(ingress[:], wire[:])
	_ = h2_driver_feed(d)
	testing.expect_value(t, d.ingress_len, 0)
	last := s._requests[s._high - 1]
	testing.expect(t, last != nil && last.handle.stream_id == 5 && !last.request.closed, "the third request is refused")
}

@(test)
h2_server_gives_up_no_more_streamed_answers_than_it_must :: proc(t: ^testing.T) {
	OPEN :: 3
	BLOCKS :: 160
	HELD :: 10
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	region, allocated := mem.alloc_bytes(BLOCKS * REQUEST_BLOCK_BYTES, budget.BLOCK_ALIGNMENT)
	assert(allocated == nil)
	defer pool_region_free(region)
	pool: budget.Block_Pool
	assert(budget.block_pool_init_fixed(&pool, region, REQUEST_BLOCK_BYTES, BLOCKS, nil) == .None)
	defer budget.block_pool_destroy(&pool)
	s := h2_refusal_server(&r, 0, OPEN)
	defer h2_refusal_server_free(s)
	s._blocks, s._handler = &pool, h2_share_handler
	sink := H2_Refusal_Sink{s}
	assert(http2.connection_sink(&s._driver.engine, h2_refusal_sink, &sink) == nil)
	peer: H2_Pool_Peer
	peer.out.allocator, peer.inbox.allocator = runtime.heap_allocator(), runtime.heap_allocator()
	defer {
		delete(peer.out)
		delete(peer.inbox)
	}
	wire := make([dynamic]u8, runtime.heap_allocator())
	defer delete(wire)
	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, nil)
	get := H2_ONE_GET
	for i in 0 ..< OPEN do h2_pool_frame(&wire, 1, 5, u32(2 * i + 1), get[:])
	h2_refusal_feed(s, wire[:], &peer)
	testing.expect(t, h2_server_run_handlers(s), "the handlers did not run")

	answers: [OPEN]Exchange_Body
	defer for &x in answers do exchange_destroy(&x)
	body := make([]u8, HELD * STORE_PIECE)
	defer delete(body)
	for &x, i in answers {
		assert(exchange_init(&x, .GET, {}) == nil)
		assert(exchange_respond(&x, {status = .OK, content_length = -1}) == nil)
		h2_test_answer(s, h2_server_slots(s)[i], &x)
		chunk, copied := owned.copy_bounded(body, len(body))
		assert(copied == nil)
		assert(exchange_submit(&x, &chunk) == .Accepted)
	}
	testing.expect_value(t, s._tally, budget.Block_Tally{ blocks = OPEN * (HELD + 1) })
	testing.expect(t, !h2_server_requests_fit(s), "there is memory enough for all")

	others: budget.Arena
	assert(budget.arena_init(&others, &pool) == .None)
	defer budget.arena_destroy(&others)
	for budget.block_tally_left(&pool) > OPEN * (HELD + 1) - 6 {
		_, failed := budget.arena_alloc(&others, 4000)
		assert(failed == nil)
	}
	testing.expect(t, !h2_server_requests_fit(s), "it has a second to finish")
	r.started._nsec -= i64(H2_FIT_PERIOD)
	testing.expect(t, h2_server_requests_fit(s), "it kept more than is left")
	for st, i in h2_server_slots(s) {
		testing.expectf(t, st.request.closed == (i == OPEN - 1), "request %d: closed %v", i, st.request.closed)
	}
	testing.expect(t, answers[OPEN - 1]._store == nil, "a given up answer still has a store")
}

h2_refusal_codes :: proc(out: []u8, streams: int) -> []u32 {
	codes := make([]u32, streams)

	for at := 0; at + 9 <= len(out); {
		b := out[at:]
		n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])

		if b[3] == 3 && n == 4 {
			codes[int(b[7]) << 8 | int(b[8])] = u32(b[11]) << 8 | u32(b[12])
		}

		at += 9 + n
	}

	return codes
}

@(test)
h2_server_that_holds_much_looks_again_every_second :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	s := h2_refusal_server(&r, 0)
	defer h2_refusal_server_free(s)
	kept := budget.BLOCK_TALLY_KEPT
	testing.expect_value(t, h2_server_next_deadline(s), Deadline{})

	for tally in ([4]budget.Block_Tally{ kept, {}, { blocks = kept.blocks + 1 }, { large = kept.large + 1 } }) {
		s._tally = tally
		now := deadline_after(&r, 0)
		wake := h2_server_next_deadline(s)

		if !budget.block_tally_above_kept(tally) {
			testing.expectf(t, wake == {}, "%v: woken with little to give", tally)
			continue
		}

		ahead := wake.at - now.at
		testing.expectf(t, ahead > 0 && ahead <= i64(H2_FIT_PERIOD) + i64(time.Second / 10), "%v: %v ahead", tally, ahead)
		testing.expect_value(t, wake.epoch, now.epoch)
		testing.expect(t, h2_server_next_deadline(s) == wake || wake.at % i64(H2_FIT_PERIOD) == 0, "the time moves with every wait")
	}

	s._tally = {}
}

@(test)
h2_server_answers_a_head_past_the_request_bytes_431 :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	s := h2_refusal_server(&r, REQUEST_BLOCK_BYTES)
	defer h2_refusal_server_free(s)
	value := make([]u8, REQUEST_BLOCK_BYTES, runtime.heap_allocator())
	defer delete(value, runtime.heap_allocator())
	for &b in value do b = 'v'
	for bytes in ([2]int{REQUEST_BLOCK_BYTES / 2, REQUEST_BLOCK_BYTES}) {
		fields := []hpack.Field {
			{":method", "GET", false},
			{":scheme", "https", false},
			{":authority", "a.example", false},
			{":path", "/", false},
			{"x-large", string(value[:bytes]), false},
		}
		summary, validated := http2.headers_validate(fields, .Request)
		testing.expect_value(t, validated, nil)
		event := http2.Headers_Event {
			stream  = {stream_id = u32(bytes)},
			kind    = .Request,
			summary = summary,
		}
		testing.expect(t, h2_server_open(s, event), "the request was admitted")
		st := s._requests[0]
		if st == nil {
			continue
		}
		if bytes == REQUEST_BLOCK_BYTES {
			testing.expect_value(t, st.answer, 431)
			testing.expect(t, st.oversized && st.unhandled, "answered by the server itself")
			testing.expect_value(t, len(st.request.headers), 0)
			testing.expect_value(t, st.reason, Error(.Capacity))
		} else {
			testing.expect_value(t, st.answer, 0)
			testing.expect(t, !st.oversized, "a head within the request bytes")
			testing.expect_value(t, len(st.request.headers[0].value), bytes)
		}
		s._requests[0] = nil
		s._high, s._slot_from = 0, 0
		h2_server_free_stream(s, st)
	}
}

H2_Quarantined :: struct {
	memory: []u8,
	image:  []u8,
}

H2_Quarantine :: struct {
	live:   [16][]u8,
	freed:  [16]H2_Quarantined,
	count:  int,
	fill:   rawptr,
}

h2_quarantine_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	q := cast(^H2_Quarantine)data
	heap := runtime.heap_allocator()
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		memory, error := heap.procedure(heap.data, mode, size, alignment, nil, 0, loc)
		for &slot in q.live {
			if slot == nil {
				slot = memory
				return memory, error
			}
		}
		panic("the quarantine tracks no more live blocks")
	}
	assert(mode == .Free)
	if old_memory == nil {
		return nil, nil
	}
	memory: []u8
	for &slot in q.live {
		if raw_data(slot) == old_memory {
			memory, slot = slot, nil
			break
		}
	}
	assert(memory != nil, "freed twice, or never allocated here")
	if q.fill != nil {
		words := (cast([^]rawptr)raw_data(memory))[:len(memory) / size_of(rawptr)]
		for &word in words {
			word = q.fill
		}
	}
	image := make([]u8, len(memory), heap)
	copy(image, memory)
	sanitizer.address_poison(memory)
	q.freed[q.count] = {memory, image}
	q.count += 1

	return nil, nil
}

h2_quarantine_end :: proc(t: ^testing.T, q: ^H2_Quarantine) {
	heap := runtime.heap_allocator()
	for block, i in q.freed[:q.count] {
		sanitizer.address_unpoison(block.memory)
		testing.expectf(t, string(block.memory) == string(block.image), "freed block %d was written", i)
		delete(block.memory, heap)
		delete(block.image, heap)
	}
	for slot, i in q.live {
		testing.expectf(t, slot == nil, "block %d was never freed", i)
	}
	q^ = {}
}

H2_Tunnel_Pass :: struct {
	d:       ^H2_Driver,
	steps:   int,
	changed: int,
	victim:  ^H2_Tunnel_State,
	opened:  ^H2_Tunnel_State,
}

h2_tunnel_pass_step :: proc(t: ^H2_Tunnel, user: rawptr) -> Resume_Result {
	(cast(^H2_Tunnel_Pass)user).steps += 1

	return .Waiting
}

h2_tunnel_pass_changed :: proc(owner: rawptr, state: ^H2_Tunnel_State) {
	(cast(^H2_Tunnel_Pass)owner).changed += 1
}

h2_tunnel_pass_closed :: proc(
	p: ^H2_Tunnel_Pass,
	stream: u32,
	step: H2_Tunnel_Step,
) -> ^H2_Tunnel_State {
	state, ok := h2_tunnel_create(p.d, {stream_id = stream}, nil)
	assert(ok)
	state.closed = true
	state.step, state.step_user = step, p

	return state
}

@(test)
h2_driver_tunnels_survives_a_step_that_releases_tunnels :: proc(t: ^testing.T) {
	q: H2_Quarantine
	d: H2_Driver
	d.allocator = {h2_quarantine_allocator, &q}
	d.tunnels_max = 4
	pass := H2_Tunnel_Pass {
		d = &d,
	}
	d.hooks = {
		owner  = &pass,
		tunnel = h2_tunnel_pass_changed,
	}
	release :: proc(t: ^H2_Tunnel, user: rawptr) -> Resume_Result {
		p := cast(^H2_Tunnel_Pass)user
		p.steps += 1
		h2_tunnel_release(p.d, p.victim)
		h2_tunnel_release(p.d, t._state)
		_, gone := h2_tunnel_get(t)
		assert(gone == .Not_Initialized)

		return .Done
	}
	own := h2_tunnel_pass_closed(&pass, 1, release)
	pass.victim = h2_tunnel_pass_closed(&pass, 3, h2_tunnel_pass_step)
	last := h2_tunnel_pass_closed(&pass, 5, h2_tunnel_pass_step)

	testing.expect(t, h2_driver_tunnels(&d))
	testing.expect_value(t, pass.steps, 2)
	testing.expect_value(t, pass.changed, 1)
	testing.expect(t, d.tunnels[0] == nil && d.tunnels[1] == nil && d.tunnels[2] == last)
	testing.expect(t, own != last)
	testing.expect_value(t, q.count, 3)
	testing.expect_value(t, d.tunnels_stepping, 0)
	testing.expect(t, d.tunnels_released == nil, "both were freed when the pass ended")

	h2_tunnel_release(&d, last)
	delete(d.tunnels, d.allocator)
	h2_quarantine_end(t, &q)
}

@(test)
h2_driver_tunnels_follows_slots_that_a_step_regrows :: proc(t: ^testing.T) {
	q: H2_Quarantine
	d: H2_Driver
	d.allocator = {h2_quarantine_allocator, &q}
	d.tunnels_max = 4
	pass := H2_Tunnel_Pass {
		d = &d,
	}
	d.hooks = {
		owner  = &pass,
		tunnel = h2_tunnel_pass_changed,
	}
	stale: H2_Tunnel_Pass
	decoy := H2_Tunnel_State {
		driver    = &d,
		closed    = true,
		dirty     = true,
		step      = h2_tunnel_pass_step,
		step_user = &stale,
	}
	open :: proc(t: ^H2_Tunnel, user: rawptr) -> Resume_Result {
		p := cast(^H2_Tunnel_Pass)user
		p.steps += 1
		p.opened = h2_tunnel_pass_closed(p, 5, h2_tunnel_pass_step)

		return .Waiting
	}
	first := h2_tunnel_pass_closed(&pass, 1, open)
	second := h2_tunnel_pass_closed(&pass, 3, h2_tunnel_pass_step)
	testing.expect_value(t, len(d.tunnels), 2)

	q.fill = &decoy
	testing.expect(t, h2_driver_tunnels(&d))
	q.fill = nil
	testing.expect_value(t, len(d.tunnels), 4)
	testing.expect_value(t, stale.steps, 0)
	testing.expect_value(t, pass.steps, 3)
	testing.expect_value(t, pass.changed, 3)
	testing.expect(t, !first.dirty && !second.dirty && !pass.opened.dirty, "all three were visited")

	h2_tunnel_release(&d, first)
	h2_tunnel_release(&d, second)
	h2_tunnel_release(&d, pass.opened)
	delete(d.tunnels, d.allocator)
	h2_quarantine_end(t, &q)
}

h2_parked_tunnel_reset_case :: proc(t: ^testing.T, local: bool) {
	f: H2_Sched
	h2_tunnel_sched_init(&f, 3, 1)
	defer h2_sched_destroy(&f)
	f.linger[0] = true
	s := f.s
	d := &s._driver
	holder, st := h2_sched_stream(&f, 3), h2_sched_stream(&f, 1)
	handle := st.handle
	h2_sched_submit(&f, 1)
	h2_sched_pass(&f)
	testing.expect(t, holder.sent == 16384, "stream 3 took the pool's chunk")
	_, refused := h2_tunnel_try(&f)
	testing.expect_value(t, refused, Error(.Pending))
	testing.expect(t, st.pool_wait && s._pool_head == st, "the tunnel heads the pool waiters")
	testing.expect_value(t, d.reap_count, 0)

	if local {
		h2_sched_on_task(&f, proc(f: ^H2_Sched) {
			h2_tunnel_reset(&f.tunnel, 8)
		})
		testing.expect(t, st.tunnel.reset_sent, "the tunnel was reset by its host")
	} else {
		wire: [dynamic]u8
		defer delete(wire)
		h2_pool_frame(&wire, 3, 0, 1, []u8{0, 0, 0, 8})
		fed := http2.connection_feed(&d.engine, wire[:], 1 << 20)
		testing.expect(t, fed.error == nil && fed.consumed == len(wire))
		testing.expect(t, st.tunnel.remote_reset, "the tunnel took its RST_STREAM")
	}
	testing.expect(t, st.tunnel.closed && !st.request.closed, "the request is still open")
	testing.expect(t, st.pool_wait && s._pool_head == st, "and still heads the pool waiters")
	testing.expect_value(t, d.reap_count, 0)

	for _ in 0 ..< 4 {
		_ = h2_driver_reap(d)
		_ = h2_driver_engine(d)
		h2_pool_drain(&d.engine, &f.peer, 1 << 30)
	}
	_, known := http2.connection_stream_output(&d.engine, handle)
	testing.expect(t, known, "no reap takes the stream while its request waits for the pool")

	h2_sched_pass(&f)
	testing.expect(t, st.request.closed && st.request.reset, "the next outputs closed the request")
	testing.expect(t, !st.pool_wait && s._pool_head != st, "which left the pool waiters")
	testing.expect(t, d.reap_count == 1 && d.reap[0] == handle.stream_id, "and only then asked for the reap")

	for _ in 0 ..< 4 {
		_ = h2_driver_reap(d)
		_ = h2_driver_engine(d)
		h2_pool_drain(&d.engine, &f.peer, 1 << 30)
	}
	_, known = http2.connection_stream_output(&d.engine, handle)
	testing.expect(t, !known && d.reap_count == 0, "the stream was reaped after its request closed")
}

@(test)
h2_server_reaps_a_tunnel_its_peer_reset_after_the_request_closed :: proc(t: ^testing.T) {
	h2_parked_tunnel_reset_case(t, false)
}

@(test)
h2_server_reaps_a_tunnel_its_host_reset_after_the_request_closed :: proc(t: ^testing.T) {
	h2_parked_tunnel_reset_case(t, true)
}

@(test)
h2_credit_wait_is_paid_at_the_rate_and_not_an_octet_under :: proc(t: ^testing.T) {
	START :: i64(7 * time.Second)
	RATE :: i64(500)
	w: H2_Credit_Wait
	testing.expect(t, h2_credit_wait_paid(w, RATE, 0, 0), "a request that waited for no credit owes octets")

	h2_credit_wait_park(&w, .Stream, START, 100, 1000)
	testing.expect_value(t, w, H2_Credit_Wait{parked_at = START, awaited = .Stream, sent_stream = 100, sent_connection = 1000})
	h2_credit_wait_leave(&w, START + i64(2 * time.Second))
	testing.expect_value(t, w, H2_Credit_Wait{waited = 2 * time.Second, waited_stream = 2 * time.Second, sent_stream = 100, sent_connection = 1000})
	testing.expect(t, !h2_credit_wait_paid(w, RATE, 100 + 999, 1000 + 999), "999 octets paid 2 s of its own window at 500 a second")
	testing.expect(t, h2_credit_wait_paid(w, RATE, 100 + 1000, 1000 + 1000), "1000 octets did not pay 2 s of its own window at 500 a second")
	testing.expect(t, !h2_credit_wait_paid(w, RATE, 100 + 999, 1000 + 1_000_000), "a sibling's octets paid the wait for the request's own window")

	h2_credit_wait_park(&w, .Connection, START + i64(3 * time.Second), 600, 7000)
	testing.expect(t, w.sent_stream == 100 && w.sent_connection == 1000, "a later wait moved the count's start")
	h2_credit_wait_leave(&w, START + i64(5 * time.Second))
	testing.expect_value(t, w.waited_stream, 2 * time.Second)
	testing.expect_value(t, w.waited, 4 * time.Second)
	testing.expect(t, !h2_credit_wait_paid(w, RATE, 100 + 1000, 1000 + 1999), "1999 octets on the connection paid 4 s of waiting")
	testing.expect(t, h2_credit_wait_paid(w, RATE, 100 + 1000, 1000 + 2000), "2000 octets on the connection did not pay 4 s of waiting")
	testing.expect(t, !h2_credit_wait_paid(w, RATE, 100 + 999, 1000 + 2000), "the connection's octets paid the wait for the request's own window")

	h2_credit_wait_park(&w, .Connection, START + i64(5 * time.Second), 1100, 3000)
	h2_credit_wait_leave(&w, START + i64(5 * time.Second) + 1)
	testing.expect(t, !h2_credit_wait_paid(w, RATE, 100 + 1000, 1000 + 2000), "a nanosecond more of waiting cost nothing")
	testing.expect(t, h2_credit_wait_paid(w, RATE, 100 + 1000, 1000 + 2001), "2001 octets did not pay 4 s and a nanosecond")

	w = {}
	h2_credit_wait_park(&w, .Connection, START, 1100, 3001)
	testing.expect(t, w.sent_stream == 1100 && w.sent_connection == 3001, "the first wait after a restart did not start the count")
	h2_credit_wait_leave(&w, START)
	testing.expect(t, h2_credit_wait_paid(w, RATE, 1100, 3001), "a wait of no time owes octets")
}

@(test)
h2_rate_covers_the_whole_range_without_overflow :: proc(t: ^testing.T) {
	LONGEST :: time.Duration(max(i64))
	testing.expect(t, h2_rate_covers(1, 0, 0), "nothing does not cover no wait")
	testing.expect(t, !h2_rate_covers(1, 0, 1), "nothing covers a nanosecond")
	testing.expect(t, h2_rate_covers(1, 1, time.Second), "an octet does not cover a second at one a second")
	testing.expect(t, !h2_rate_covers(1, 1, time.Second + 1), "an octet covers more than a second at one a second")
	testing.expect(t, !h2_rate_covers(max(i64), max(i64), LONGEST), "the largest count covers the longest wait at the highest rate")
	testing.expect(t, h2_rate_covers(max(i64), max(i64), time.Second), "the largest count does not cover a second at its own rate")
	testing.expect(t, !h2_rate_covers(max(i64), max(i64) - 1, time.Second), "one octet under the highest rate covers a second")
	testing.expect(t, h2_rate_covers(1, max(i64), LONGEST), "the largest count does not cover the longest wait at one a second")
}

h2_credit_advance :: proc(q: ^H2_Credit, d: time.Duration) {
	q.r.started._nsec -= i64(d)
}

h2_credit_resets :: proc(q: ^H2_Credit, stream: u32) -> (count: int) {
	at := 0
	out := q.peer.out[:]
	for at + 9 <= len(out) {
		length := int(out[at]) << 16 | int(out[at + 1]) << 8 | int(out[at + 2])
		id := (u32(out[at + 5]) & 0x7f) << 24 | u32(out[at + 6]) << 16 | u32(out[at + 7]) << 8 | u32(out[at + 8])
		if out[at + 3] == 3 && id == stream && length == 4 && at + 13 <= len(out) && out[at + 12] == u8(http2.Error_Code.Cancel) {
			count += 1
		}
		at += 9 + length
	}
	return
}

h2_credit_framed :: proc(q: ^H2_Credit, st: ^H2_Server_Stream) -> (own, connection: i64) {
	output, ok := http2.connection_stream_output(&q.s._driver.engine, st.handle)
	assert(ok)
	return output.data_sent, output.connection_data_sent
}

H2_Dribble_Case :: struct {
	config_rate: int,
	stream_rate: int,
	reset:       bool,
}

@(test)
h2_server_resets_a_stream_whose_window_dribbles_under_the_rate :: proc(t: ^testing.T) {
	cases := []H2_Dribble_Case{{500, 0, true}, {-1, 0, false}, {0, 0, false}, {500, -1, false}, {-1, 500, true}}
	for c in cases {
		q: H2_Credit
		h2_credit_init(&q, 0, {false, false, true})
		s := q.s
		s._config.response_min_rate = c.config_rate
		st := q.streams[0]
		st.response_rate = c.stream_rate

		h2_credit_passes(&q, 4)
		testing.expect_value(t, st.credit, H2_Server_Credit.Stream)
		armed := st.deadline
		testing.expect_value(t, st.credit_wait.awaited, H2_Server_Credit.Stream if c.reset else H2_Server_Credit.None)

		h2_credit_advance(&q, 50 * time.Second)
		h2_credit_send(&q, 8, 0, 1, []u8{0, 0, 0x04, 0})
		h2_credit_passes(&q, 4)
		own, _ := h2_credit_framed(&q, st)
		testing.expectf(t, own == 1024 && st.sent == 1024 && !st.request.closed, "%v: the grant let %v octets out, closed %v", c, own, st.request.closed)
		testing.expect_value(t, st.credit, H2_Server_Credit.Stream)
		if c.reset {
			testing.expectf(t, st.deadline == armed, "%v: 1024 octets after 50 s restarted the idle deadline", c)
			testing.expectf(t, st.credit_wait.waited_stream >= 50 * time.Second, "%v: the wait was forgotten: %v", c, st.credit_wait.waited_stream)
		} else {
			testing.expectf(t, st.deadline.at >= armed.at + i64(50 * time.Second), "%v: without a rate a frame restarts the idle deadline", c)
			testing.expect_value(t, st.credit_wait, H2_Credit_Wait{})
		}

		h2_credit_advance(&q, 15 * time.Second)
		h2_credit_passes(&q, 4)
		if c.reset {
			testing.expectf(t, st.request.closed && st.request.reset, "%v: the dribbled stream outlived its idle timeout", c)
			testing.expect_value(t, st.reason, Error(.Deadline_Exceeded))
			testing.expect_value(t, h2_credit_resets(&q, 1), 1)
		} else {
			testing.expectf(t, !st.request.closed, "%v: reset without a rate", c)
			testing.expect_value(t, h2_credit_resets(&q, 1), 0)
		}
		testing.expect(t, q.streams[1].request.closed && q.streams[1].request.reset, "the stream granted nothing outlived its idle timeout")
		testing.expect(t, !s._driver.failed && !s._driver.peer_gone, "the connection went with its stream")
		h2_credit_destroy(&q)
	}
}

@(test)
h2_server_keeps_a_stream_whose_window_opens_at_the_rate :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 0, {false, false, true}, {4 * H2_CREDIT_CHUNK, H2_CREDIT_CHUNK, H2_CREDIT_CHUNK})
	defer h2_credit_destroy(&q)
	q.s._config.response_min_rate = 500
	st := q.streams[0]
	grant := []u8{0, 0, 0x40, 0}

	h2_credit_passes(&q, 4)
	armed := st.deadline

	h2_credit_advance(&q, 20 * time.Second)
	h2_credit_send(&q, 8, 0, 1, grant)
	h2_credit_passes(&q, 4)
	testing.expect_value(t, st.sent, i64(H2_CREDIT_CHUNK))
	testing.expectf(t, st.deadline.at >= armed.at + i64(20 * time.Second), "16384 octets after 20 s did not restart the idle deadline")
	testing.expect_value(t, st.credit_wait.waited, time.Duration(0))
	testing.expect(t, st.credit == .Stream && st.credit_wait.awaited == .Stream, "the stream does not wait for its window again")
	armed = st.deadline

	h2_credit_advance(&q, 50 * time.Second)
	h2_credit_send(&q, 8, 0, 1, grant)
	h2_credit_passes(&q, 4)
	testing.expect_value(t, st.sent, i64(2 * H2_CREDIT_CHUNK))
	testing.expect(t, st.deadline == armed, "16384 octets after 50 s restarted the idle deadline")

	h2_credit_advance(&q, time.Second)
	h2_credit_send(&q, 8, 0, 1, grant)
	h2_credit_passes(&q, 4)
	testing.expect_value(t, st.sent, i64(3 * H2_CREDIT_CHUNK))
	testing.expectf(t, st.deadline.at >= armed.at + i64(51 * time.Second), "32768 octets after 51 s did not restart the idle deadline")
	testing.expect_value(t, st.credit_wait.waited, time.Duration(0))

	h2_credit_advance(&q, 55 * time.Second)
	h2_credit_passes(&q, 4)
	testing.expect(t, !st.request.closed, "a stream that kept the rate was reset")

	h2_credit_send(&q, 8, 0, 1, grant)
	h2_credit_passes(&q, 6)
	octets, ended := h2_credit_received(&q, 1)
	testing.expectf(t, octets == 4 * H2_CREDIT_CHUNK && ended, "stream 1 received %v octets, end %v", octets, ended)
	testing.expect(t, st.request.closed && !st.request.reset, "stream 1 did not complete")
	testing.expect_value(t, h2_credit_resets(&q, 1), 0)
}

@(test)
h2_server_keeps_a_stream_while_the_connections_window_moves_at_the_rate :: proc(t: ^testing.T) {
	q: H2_Credit
	h2_credit_init(&q, 65535, {false, false, false})
	defer h2_credit_destroy(&q)
	s := q.s
	s._config.response_min_rate = 500
	s._driver.engine._state._inbound._send_window = 0
	first, second, third := q.streams[0], q.streams[1], q.streams[2]

	h2_credit_passes(&q, 2)
	testing.expect_value(t, s._credit_count, 3)
	testing.expect_value(t, second.credit_wait.awaited, H2_Server_Credit.Connection)
	armed, idle := second.deadline, third.deadline

	h2_credit_advance(&q, 50 * time.Second)
	h2_credit_send(&q, 8, 0, 0, []u8{0, 0, 0x75, 0x30})
	h2_credit_passes(&q, 6)
	testing.expect(t, first.request.closed && !first.request.reset, "stream 1 did not complete")
	own, connection := h2_credit_framed(&q, second)
	testing.expect_value(t, own, i64(30000 - H2_CREDIT_CHUNK))
	testing.expect_value(t, connection, i64(30000))
	left, _ := h2_credit_framed(&q, third)
	testing.expect_value(t, left, i64(0))
	testing.expectf(t, second.deadline.at >= armed.at + i64(50 * time.Second), "stream 3 was held to the octets its sibling took: the connection moved 30000 in 50 s")
	testing.expect_value(t, second.credit_wait.waited_stream, time.Duration(0))
	testing.expect_value(t, second.credit_wait.awaited, H2_Server_Credit.Connection)
	testing.expect(t, third.deadline == idle, "a stream none of whose octets left restarted its idle deadline")

	h2_credit_advance(&q, 15 * time.Second)
	h2_credit_passes(&q, 4)
	testing.expect(t, !second.request.closed, "a stream was reset for the credit its sibling took")
	testing.expect(t, third.request.closed && third.request.reset, "the stream none of whose octets left outlived its idle timeout")
	testing.expect_value(t, third.reason, Error(.Deadline_Exceeded))
}

@(test)
h2_server_resets_the_streams_of_a_connection_whose_window_dribbles :: proc(t: ^testing.T) {
	for rate in ([]int{500, -1}) {
		q: H2_Credit
		h2_credit_init(&q, 65535, {false, false, false})
		s := q.s
		s._config.response_min_rate = rate
		s._driver.engine._state._inbound._send_window = 0
		first := q.streams[0]

		h2_credit_passes(&q, 2)
		testing.expect_value(t, s._credit_count, 3)
		armed := first.deadline

		h2_credit_advance(&q, 50 * time.Second)
		h2_credit_send(&q, 8, 0, 0, []u8{0, 0, 0x04, 0})
		h2_credit_passes(&q, 4)
		own, connection := h2_credit_framed(&q, first)
		testing.expect_value(t, own, i64(1024))
		testing.expect_value(t, connection, i64(1024))
		testing.expectf(t, (first.deadline == armed) == (rate > 0), "rate %v: the idle deadline moved from %v to %v", rate, armed.at, first.deadline.at)

		h2_credit_advance(&q, 15 * time.Second)
		h2_credit_passes(&q, 4)
		testing.expectf(t, first.request.closed == (rate > 0), "rate %v: stream 1 closed %v", rate, first.request.closed)
		if rate > 0 {
			testing.expect(t, first.request.reset, "stream 1 was not reset")
			testing.expect_value(t, first.reason, Error(.Deadline_Exceeded))
			testing.expect_value(t, h2_credit_resets(&q, 1), 1)
			for st in q.streams[1:] {
				testing.expectf(t, st.request.closed && st.request.reset, "stream %v, none of whose octets left, outlived its idle timeout", st.handle.stream_id)
			}
		}
		testing.expect(t, !s._driver.failed && !s._driver.peer_gone, "the connection went with its streams")
		h2_credit_destroy(&q)
	}
}

h2_one_send :: proc(o: ^H2_One, kind, flags: u8, stream: u32, payload: []u8) {
	at := len(o.wire)
	h2_pool_frame(&o.wire, kind, flags, stream, payload)
	for _ in 0 ..< 100 {
		fed := http2.connection_feed(&o.s._driver.engine, o.wire[at:], 1 << 20)
		assert(fed.error == nil)
		at += fed.consumed
		if at == len(o.wire) && fed.status != .Yield {
			h2_server_ready(o.st)
			return
		}
	}
	assert(false, "the frame was not read")
}

h2_one_passes :: proc(o: ^H2_One, passes: int) {
	for _ in 0 ..< passes {
		h2_server_outputs(o.s)
		h2_pool_drain(&o.s._driver.engine, &o.peer, 1 << 30)
	}
}

h2_one_submit :: proc(o: ^H2_One, octets: int) {
	heap := runtime.heap_allocator()
	body := make([]u8, octets, heap)
	defer delete(body, heap)
	chunk, made := owned.copy_bounded(body, len(body), heap)
	assert(made == nil)
	assert(exchange_submit(o.x, &chunk) == .Accepted)
	h2_server_ready(o.st)
}

@(test)
h2_server_forgives_the_wait_of_a_stream_that_took_all_its_handler_produced :: proc(t: ^testing.T) {
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true, []u8{0, 4, 0, 0, 0, 0})
	defer h2_one_destroy(&o)
	o.s._config.response_min_rate = 500
	o.s._config.response_idle_timeout = time.Minute
	st := o.st
	assert(exchange_respond(o.x, {status = .OK, content_length = -1}) == nil)
	h2_one_passes(&o, 4)
	testing.expect(t, st.head_sent && st.credit == .None, "the head left and nothing waits")

	h2_one_submit(&o, 9)
	h2_one_passes(&o, 2)
	testing.expect_value(t, st.credit, H2_Server_Credit.Stream)
	armed := st.deadline

	h2_one_advance(&o, 10 * time.Second)
	h2_one_send(&o, 8, 0, 1, []u8{0, 0, 0, 9})
	h2_one_passes(&o, 3)
	testing.expect_value(t, st.sent, i64(9))
	testing.expectf(t, st.deadline.at >= armed.at + i64(10 * time.Second), "an event that left whole after 10 s did not restart the idle deadline")
	testing.expect_value(t, st.credit_wait, H2_Credit_Wait{})
	testing.expect_value(t, st.credit, H2_Server_Credit.None)

	h2_one_submit(&o, 3000)
	h2_one_passes(&o, 2)
	testing.expect_value(t, st.credit, H2_Server_Credit.Stream)
	armed = st.deadline
	h2_one_advance(&o, 10 * time.Second)
	h2_one_send(&o, 8, 0, 1, []u8{0, 0, 0x04, 0})
	h2_one_passes(&o, 3)
	testing.expect_value(t, st.sent, i64(9 + 1024))
	testing.expect(t, st.deadline == armed, "1024 octets of 3000 after 10 s restarted the idle deadline")

	h2_one_advance(&o, 55 * time.Second)
	h2_one_passes(&o, 3)
	testing.expect(t, st.request.closed && st.request.reset, "the stream that owes octets outlived its idle timeout")
	testing.expect_value(t, st.reason, Error(.Deadline_Exceeded))
}

@(test)
h2_server_charges_its_handler_nothing_and_a_stalled_write_to_the_connection :: proc(t: ^testing.T) {
	CHUNK :: 16384
	o: H2_One
	block := H2_ONE_GET
	h2_one_init(&o, block[:], true)
	defer h2_one_destroy(&o)
	o.s._config.response_min_rate = 500
	o.s._config.response_idle_timeout = time.Minute
	st := o.st
	assert(exchange_respond(o.x, {status = .OK, content_length = -1}) == nil)
	h2_one_passes(&o, 4)
	testing.expect(t, st.head_sent && st.sent == 0, "the head left alone")
	armed := st.deadline

	h2_one_advance(&o, 50 * time.Second)
	h2_one_submit(&o, 8 * CHUNK)
	h2_server_outputs(o.s)
	held := st.sent
	testing.expectf(t, held > 0 && held < 8 * CHUNK, "the write that takes nothing held %v octets back", held)
	testing.expectf(t, st.deadline.at >= armed.at + i64(50 * time.Second), "a frame queued after the handler's 50 s did not restart the idle deadline")
	testing.expect_value(t, st.credit, H2_Server_Credit.None)
	testing.expect_value(t, st.credit_wait.awaited, H2_Server_Credit.Connection)
	testing.expect_value(t, st.credit_wait.waited, time.Duration(0))
	armed = st.deadline

	h2_one_advance(&o, 50 * time.Second)
	h2_one_passes(&o, 4)
	testing.expectf(t, st.sent > held && !st.request.closed, "the frames left and %v octets followed", st.sent - held)
	testing.expectf(t, st.deadline.at >= armed.at + i64(50 * time.Second), "frames that left after the write's 50 s did not restart the idle deadline")
	testing.expect_value(t, st.credit_wait.waited_stream, time.Duration(0))

	h2_one_advance(&o, 50 * time.Second)
	h2_one_passes(&o, 16)
	testing.expect_value(t, st.sent, i64(8 * CHUNK))
	testing.expect(t, !st.request.closed, "a stream that waited on its handler and its write was reset")
}

H2_Spare_Memory :: struct {
	backing: mem.Allocator,
	left:    int,
}

h2_spare_allocator :: proc(spare: ^H2_Spare_Memory) -> mem.Allocator {
	return {
		procedure = proc(
			data: rawptr,
			mode: mem.Allocator_Mode,
			size, alignment: int,
			old: rawptr,
			old_size: int,
			location := #caller_location,
		) -> (
			[]u8,
			mem.Allocator_Error,
		) {
			spare := cast(^H2_Spare_Memory)data

			if mode == .Alloc || mode == .Alloc_Non_Zeroed {
				if spare.left == 0 {
					return nil, .Out_Of_Memory
				}

				spare.left -= 1
			}

			return spare.backing.procedure(spare.backing.data, mode, size, alignment, old, old_size, location)
		},
		data      = spare,
	}
}

@(test)
h2_server_lists_grow_with_the_open_streams_and_shrink_again :: proc(t: ^testing.T) {
	spare := H2_Spare_Memory {
		backing = context.allocator,
		left    = max(int),
	}
	s := new(H2_Server)
	defer free(s)
	s._requests_max = 40
	s._config.allocator = h2_spare_allocator(&spare)
	testing.expect_value(t, h2_server_lists_init(s, s._config.allocator), nil)
	defer h2_server_lists_free(s, s._config.allocator)
	st: H2_Server_Stream
	s._due[H2_REQUESTS_INITIAL - 1] = &st

	for step in ([?][2]int{{1, 4}, {4, 4}, {5, 8}, {8, 8}, {9, 16}, {17, 32}, {33, 40}, {40, 40}}) {
		testing.expect(t, h2_server_list_fit(s, &s._due, step[0]))
		testing.expect_value(t, len(s._due), step[1])
		testing.expect_value(t, s._due[H2_REQUESTS_INITIAL - 1], &st)
	}

	testing.expect_value(t, len(s._requests), H2_REQUESTS_INITIAL)
	testing.expect_value(t, len(s._by_slot), H2_REQUESTS_INITIAL)
	testing.expect(t, h2_server_list_fit(s, &s._by_slot, H2_REQUESTS_KEPT))
	testing.expect_value(t, len(s._by_slot), H2_REQUESTS_KEPT)
	spare.left = 0
	testing.expect(t, !h2_server_list_fit(s, &s._requests, 5), "refused memory")
	testing.expect_value(t, len(s._requests), H2_REQUESTS_INITIAL)
	spare.left = 3
	h2_server_trim(s)

	testing.expect_value(t, len(s._requests), H2_REQUESTS_INITIAL)
	testing.expect_value(t, len(s._due), H2_REQUESTS_INITIAL)
	testing.expect(t, s._due[H2_REQUESTS_INITIAL - 1] == nil)
	testing.expect_value(t, len(s._by_slot), H2_REQUESTS_KEPT)
	testing.expect_value(t, spare.left, 2)
}

@(test)
h2_a_driver_forgets_a_stream_that_the_engine_no_longer_has :: proc(t: ^testing.T) {
	heap := runtime.heap_allocator()
	GONE :: http2.Stream_Handle{stream_id = 77}
	d := H2_Driver {
		allocator    = heap,
		engine_ready = true,
		reap_max     = 8,
		hooks        = {streams = proc(_: rawptr) -> bool {return false}},
	}
	defer delete(d.reap, heap)
	config := http2.Config {
		role                    = .Server,
		limits                  = H2_SERVER_DEFAULT_LIMITS,
		initial_stream_capacity = 1,
	}
	assert(http2.connection_init(&d.engine, config, {max_stream_capacity = 8, header_sections = 4}, heap) == nil)
	defer assert(http2.connection_destroy(&d.engine) == nil)
	sink: H2_Test_Sink
	h2_test_sink_attach(&d.engine, &sink)
	peer: H2_Pool_Peer
	peer.out.allocator, peer.inbox.allocator = heap, heap
	defer {
		delete(peer.out)
		delete(peer.inbox)
	}

	testing.expect(t, h2_driver_remember(&d, GONE))
	testing.expect_value(t, d.reap_count, 1)
	testing.expect(t, h2_driver_reap(&d))
	testing.expect_value(t, d.reap_count, 0)

	h2_driver_shutdown(&d)
	_ = http2.connection_flush(&d.engine, 1 << 20)
	h2_pool_drain(&d.engine, &peer, 1 << 30)
	testing.expect(t, h2_driver_finished(&d), "all is sent and no stream is open")
	testing.expect(t, h2_driver_remember(&d, GONE))
	testing.expect(t, h2_driver_finished(&d), "a stream that is gone sends nothing any more")
}

@(test)
h2_a_driver_takes_more_stream_numbers_only_when_none_is_left :: proc(t: ^testing.T) {
	heap := runtime.heap_allocator()
	d := H2_Driver {
		allocator    = heap,
		engine_ready = true,
		reap_max     = 8,
	}
	defer delete(d.reap, heap)
	limits := H2_SERVER_DEFAULT_LIMITS
	limits.streams = 4
	config := http2.Config {
		role                    = .Server,
		limits                  = limits,
		initial_stream_capacity = 1,
	}
	assert(http2.connection_init(&d.engine, config, {max_stream_capacity = 8, header_sections = 4}, heap) == nil)
	defer assert(http2.connection_destroy(&d.engine) == nil)
	sink: H2_Test_Sink
	h2_test_sink_attach(&d.engine, &sink)
	peer: H2_Pool_Peer
	peer.out.allocator, peer.inbox.allocator = heap, heap
	wire := make([dynamic]u8, heap)
	defer {
		delete(peer.out)
		delete(peer.inbox)
		delete(wire)
	}

	testing.expect(t, !h2_driver_grow(&d), "the only number is free")
	stats, _ := http2.connection_stats(&d.engine)
	testing.expect_value(t, stats.metadata_capacity, 1)

	append(&wire, http2.CLIENT_PREFACE)
	h2_pool_frame(&wire, 4, 0, 0, nil)
	get := H2_ONE_GET
	h2_pool_frame(&wire, 1, 5, 1, get[:])

	for at := 0; at < len(wire); {
		fed := http2.connection_feed(&d.engine, wire[at:], 1 << 20)
		assert(fed.error == nil && fed.status != .Backpressure)
		at += fed.consumed
		h2_pool_drain(&d.engine, &peer, 1 << 30)
	}

	testing.expect_value(t, sink.opened, 1)
	testing.expect(t, h2_driver_grow(&d), "the only number is taken")
	stats, _ = http2.connection_stats(&d.engine)
	testing.expect_value(t, stats.metadata_capacity, 2)
	testing.expect_value(t, stats.metadata_free, 1)
	testing.expect(t, !h2_driver_grow(&d), "one of two numbers is free")
	stats, _ = http2.connection_stats(&d.engine)
	testing.expect_value(t, stats.metadata_capacity, 2)
}

@(test)
h2_server_lists_that_get_no_memory_leave_nothing_behind :: proc(t: ^testing.T) {
	for granted in 0 ..< 3 {
		spare := H2_Spare_Memory {
			backing = context.allocator,
			left    = granted,
		}
		s := new(H2_Server)
		defer free(s)
		s._requests_max = 200
		testing.expect_value(t, h2_server_lists_init(s, h2_spare_allocator(&spare)), mem.Allocator_Error.Out_Of_Memory)
		testing.expect(t, s._requests == nil && s._due == nil && s._by_slot == nil)
	}
}
