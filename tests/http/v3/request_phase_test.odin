package http3
import "core:testing"
import "shared:async/quic/conn"
import "core:time"

@(test)
h3_phase_partial_receive_is_released_without_dispatch :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	slot := &s.in_streams[0]
	slot.used = true
	slot.opened = true
	slot.request.deadline = time.time_add(time.now(), -time.Second)
	slot.phase = .Header
	slot.phase_until = 10
	assert(request_phase_tick_at(s, 10))
	testing.expect(t, slot.released && !s.dead && !s.timeout_closing)
}

@(test)
h3_phase_ready_blocked_response_releases_without_connection_close :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	slot := &s.in_streams[0]
	slot.used = true
	slot.opened = true
	slot.dispatched = true
	slot.ready = true
	slot.request.deadline = time.time_add(time.now(), -time.Second)
	slot.phase = .Response
	slot.phase_until = 10
	assert(request_phase_tick_at(s, 10))
	testing.expect(t, slot.released && !s.dead && !s.timeout_closing)
}

@(private)
phase_test_policy :: proc() -> Request_Phase_Policy {
	return {
		enabled = true,
		header = 10 * time.Millisecond,
		body = 20 * time.Millisecond,
		large_body = 30 * time.Millisecond,
		response = 40 * time.Millisecond,
		connect_accept = 50 * time.Millisecond,
		connect_close = 60 * time.Millisecond,
		large_body_threshold = 4096,
	}
}

@(test)
h3_phase_policy_requires_explicit_bounded_values_and_legacy_is_unset :: proc(t: ^testing.T) {
	policy := phase_test_policy()
	testing.expect(t, request_phases_valid(policy) && request_phases_valid({}))
	policy.body = 0
	testing.expect(t, !request_phases_valid(policy))
	policy.body = -1
	testing.expect(t, !request_phases_valid(policy))
	policy.body = 25 * time.Hour
	testing.expect(t, !request_phases_valid(policy))
	policy = phase_test_policy()
	policy.large_body_threshold = -1
	testing.expect(t, !request_phases_valid(policy))
	s := new(Live)
	defer free(s)
	s.transport.bufs[0].used = true
	s.in_streams[0].used = true
	assert(request_phase_tick_at(s, max(i64)))
	testing.expect(t, !s.in_streams[0].released && s.in_streams[0].phase == .None)
}

@(test)
h3_phase_sparse_header_observation_is_not_readability_and_does_not_refresh :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	s.transport.bufs[0] = {
		used = true,
		id   = 0,
	}

	// A stream record with nothing readable: the transport holds sparse bytes
	// in its own block pool, so only the record is visible here.
	assert(request_phase_tick_at(s, 100))
	slot := &s.in_streams[0]
	testing.expect(t, slot.phase == .Header && slot.phase_until == 110 && slot.handler_until == 0)
	request_phase_handler_start(s, slot, 30 * time.Second, 105)
	testing.expect(t, slot.phase_until == 110 && slot.handler_until == 30105)
	assert(request_phase_tick_at(s, 109))
	testing.expect(t, !slot.released && slot.phase_until == 110)
	assert(request_phase_tick_at(s, 110))
	testing.expect(t, slot.released && !s.dead)
	assert(request_phase_tick_at(s, 1000))
	testing.expect(t, slot.released)
}

@(test)
h3_phase_body_size_selection_and_progress_do_not_renew_budget :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)

	for length, i in ([]string{"4096", "4097", ""}) {
		slot := &s.in_streams[i]
		slot.used = true
		slot.id = u64(i * 4)
		slot.phase = .Header
		headers := [1]Field{{"content-length", length, false}}

		if length != "" {
			slot.request.headers = headers[:]
		}

		assert(request_phase_headers(s, slot, 100))
		expected := i64(130) if i == 1 else 120
		testing.expect_value(t, slot.phase_until, expected)
		slot.contig = 1
		assert(request_phase_tick_at(s, 119))
		testing.expect_value(t, slot.phase_until, expected)
	}

	assert(request_phase_tick_at(s, 120))
	testing.expect(t, s.in_streams[0].released && !s.in_streams[1].released && s.in_streams[2].released)
}

@(test)
h3_phase_expiry_releases_once_while_healthy_handler_continues :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	probe: Qpack_Cancel_Probe
	s.on_request_user = &probe
	s.on_request_release = qpack_cancel_probe_release
	s.on_request = qpack_cancel_probe_handler
	expired := &s.in_streams[0]
	expired.used = true
	expired.dispatched = true
	expired.phase = .Response
	expired.phase_until = 100
	expired.response.stream = {
		data = &probe,
		drop = qpack_cancel_probe_drop,
	}

	healthy := &s.in_streams[1]
	healthy.used = true
	healthy.id = 4
	healthy.dispatched = true
	healthy.phase = .Handler
	healthy.phase_until = transport_now() + 10000
	assert(request_phase_tick_at(s, 100))
	assert(live_prepare_response(s, healthy))
	assert(request_phase_tick_at(s, 101))
	live_release(s, expired)
	testing.expect(
		t,
		probe.released == 1 &&
		probe.dropped == 1 &&
		probe.handled == 1 &&
		healthy.ready &&
		!healthy.released &&
		!s.timeout_closing &&
		!s.dead,
	)
	live_release(s, healthy)
}

@(test)
h3_phase_connect_tunnel_has_no_ordinary_lifetime_and_close_is_finite :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	slot := &s.in_streams[0]
	slot.used = true
	slot.extended = true
	request_phase_begin(s, slot, .Connect_Accept, 50 * time.Millisecond, 100)
	assert(request_phase_tick_at(s, 149))
	testing.expect(t, !slot.released)
	slot.phase = .Tunnel
	slot.phase_until = 0
	assert(request_phase_tick_at(s, 1000000))
	testing.expect(t, !slot.released)
	request_phase_begin(s, slot, .Connect_Closing, 60 * time.Millisecond, 1000000)
	assert(request_phase_tick_at(s, 1000059))
	testing.expect(t, !slot.released)
	assert(request_phase_tick_at(s, 1000060))
	testing.expect(t, slot.released && !s.dead)
}

@(test)
h3_phase_parser_waits_for_complete_headers_then_arms_body_until_fin :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	s.config.request_phases.header = time.Second
	observed := transport_now() - 50
	s.transport.bufs[0] = {
		used = true,
		id   = 0,
	}

	assert(request_phase_tick_at(s, observed))
	slot := &s.in_streams[0]
	header_until := slot.phase_until
	testing.expect(t, slot.handler_until == 0 && header_until == observed + 1000)
	fields := []Field {
		{":method", "POST", false},
		{":scheme", "https", false},
		{":authority", "fixture.invalid", false},
		{":path", "/", false},
		{"content-length", "0", false},
	}

	block: [512]u8
	bn, e := headers_encode(&s.enc, 0, block[:], fields, .Request)
	assert(e.kind == .None)
	assert(live_slot_buffer(s, slot))
	defer live_slot_free(s, slot)
	n, fe := frame_encode(slot.buf[:], FRAME_HEADERS, block[:bn])
	assert(fe.kind == .None)
	slot.contig = n - 1
	parse_before := transport_now()
	assert(live_request_frames(s, slot))
	parse_after := transport_now()
	testing.expect(t, slot.phase == .Header && !slot.dispatched && slot.phase_until == header_until)
	testing.expect(
		t,
		slot.handler_until >= parse_before + 30000 &&
		slot.handler_until <= parse_after + 30000 &&
		slot.handler_until > observed + 30000,
	)
	slot.contig = n
	assert(live_request_frames(s, slot))
	testing.expect(t, slot.phase == .Body && !slot.dispatched)
	body_until := slot.phase_until
	slot.fin = true
	assert(live_request_frames(s, slot))
	testing.expect(
		t,
		slot.dispatched &&
		slot.phase == .Handler &&
		slot.phase_until == slot.handler_until &&
		body_until != slot.phase_until,
	)
	slot.phase = .Response
	slot.phase_until = 12345
	assert(live_request_frames(s, slot))
	testing.expect(t, slot.phase == .Response && slot.phase_until == 12345)
	live_release(s, slot)
}

@(test)
h3_phase_qpack_feedback_backpressure_cannot_retain_application_ownership :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	s.transport.bufs[0] = {
		used = true,
		id   = 0,
	}

	assert(request_phase_tick_at(s, 100))
	slot := &s.in_streams[0]
	slot.qpack_waiting = true
	append(&slot.request_body, ..[]u8{1, 2, 3})
	s.decoder.n = len(s.decoder.data)
	assert(request_phase_tick_at(s, 110))
	testing.expect(t, slot.released && slot.cancel_pending && slot.request_body == nil && !s.dead)
	s.decoder.sent = s.decoder.n
	assert(live_cancel_request(s, slot))
	assert(request_phase_tick_at(s, 111))
	testing.expect(t, !slot.cancel_pending && s.qpack.stats.cancellations == 1)
}

@(test)
h3_phase_disabled_preserves_legacy_pending_connection_deadline :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	slot := &s.in_streams[0]
	slot.used = true
	slot.dispatched = true
	slot.request.deadline = time.time_add(time.now(), -time.Second)
	testing.expect(t, !live_prepare_response(s, slot) && s.timeout_closing && slot.released)
}

@(test)
h3_phase_native_exact_credit_blocks_headers_body_and_connect_but_not_empty_fin :: proc(t: ^testing.T) {
	p := open_pair(t)
	defer close_pair(p)
	s := new(Live)
	defer free(s)
	original := p.server
	p.server = &s.transport
	defer {
		p.server = original
	}

	assert(
		conn.init(
			&s.transport,
			{
				role = .Server,
				local_cid = []u8{8, 7, 6, 5, 4, 3, 2, 1},
				peer_cid = []u8{1, 2, 3, 4, 5, 6, 7, 8},
				material = material_of(p.flight),
				limits = wide_limits(),
				max_datagram = 1200,
			},
		) ==
		.None,
	)
	defer conn.destroy(&s.transport)
	pair_settle(t, p)

	for id in ([]u64{0, 4, 8, 12, 16, 20}) {
		n, e := conn.write(p.client, id, []u8{1}, true)
		assert(n == 1 && e == .None)
	}

	pair_settle(t, p)
	// Actual authenticated Core owners and incoming request streams. Zero peer
	// send credit is finite transport backpressure, not a mock error return.
	s.transport.directional_limits = true
	s.transport.peer_bidi_local = 0
	s.config.request_phases = phase_test_policy()
	s.adopted = true
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)

	for id, i in ([]u64{0, 4}) {
		slot := &s.in_streams[i]
		slot.used = true
		slot.id = id
		slot.ready = true
		slot.dispatched = true
		slot.phase = .Response
		slot.phase_until = 100

		if i == 0 {
			slot.response_n = 1
		} else {
			slot.response.body = []u8{1}
		}

		live_write_response(s, slot)
		testing.expect(t, !s.dead && !slot.released && !slot.sent && slot.response_at == 0)
	}

	endpoint := Connect_Stream {
		transport = &s.transport,
		id        = 8,
		output_n  = 1,
	}

	testing.expect(t, connect_flush(&endpoint) && !endpoint.failed && endpoint.output_at == 0)
	fin := &s.in_streams[2]
	fin.used = true
	fin.id = 12
	fin.ready = true
	fin.phase = .Response
	fin.phase_until = 100
	live_write_response(s, fin)
	testing.expect(t, fin.released && fin.sent && fin.request.completed && !s.dead)

	if !request_phase_tick_at(s, 100) {
		testing.expect(t, false, "stream-only expiration failed")
		return
	}

	testing.expect(t, s.in_streams[0].released && s.in_streams[1].released && !s.dead && !s.timeout_closing)
	// Disabled policy also waits, adds no deadline and resumes on real credit.
	s.config.request_phases = {}
	legacy := live_in_stream(s, 16)
	legacy^ = {
		used       = true,
		id         = 16,
		ready      = true,
		response_n = 1,
	}

	live_write_response(s, legacy)
	assert(request_phase_tick_at(s, max(i64)))
	testing.expect(t, !s.dead && !legacy.released && legacy.phase == .None)

	for &buffer in s.transport.bufs {
		if buffer.id == 16 || buffer.id == 8 {
			buffer.send_limit = 16
		}
	}

	live_write_response(s, legacy)
	testing.expect(t, legacy.released && legacy.request.completed && !s.dead)
	testing.expect(t, connect_flush(&endpoint) && !endpoint.failed && endpoint.output_n == 0)
	testing.expect(
		t,
		stream_write_wait(.Capacity) &&
		stream_write_wait(.Flow_Control) &&
		!stream_write_wait(.Protocol) &&
		!stream_write_wait(.Failed),
	)
	s.config.request_phases = phase_test_policy()
	closing := live_in_stream(s, 20)
	closing^ = {
		used     = true,
		id       = 20,
		ready    = true,
		extended = true,
		phase    = .Connect_Accept,
	}

	closing.connect = new(Connect_Stream)
	defer live_slot_free(s, closing)
	closing.connect.transport = &s.transport
	closing.connect.id = 20
	closing.request.connect = closing.connect
	closing.response.duplex.resume = proc(_: rawptr, _: ^Connect_Stream) -> Duplex_Status {return .Done}
	live_write_response(s, closing)
	testing.expect(t, closing.phase == .Connect_Closing && closing.connect.app_done && !closing.released)
	end := closing.phase_until
	assert(request_phase_tick_at(s, end - 1))
	testing.expect(t, !closing.released)
	assert(request_phase_tick_at(s, end))
	testing.expect(t, closing.released && !s.dead && !s.timeout_closing)
}

@(test)
h3_phase_transport_blocked_qpack_feedback_retires_once_and_sibling_completes :: proc(t: ^testing.T) {
	p := open_pair(t)
	defer close_pair(p)
	s := new(Live)
	defer free(s)
	original := p.server
	p.server = &s.transport
	defer {
		p.server = original
	}

	assert(
		conn.init(
			&s.transport,
			{
				role = .Server,
				local_cid = []u8{8, 7, 6, 5, 4, 3, 2, 1},
				peer_cid = []u8{1, 2, 3, 4, 5, 6, 7, 8},
				material = material_of(p.flight),
				limits = wide_limits(),
				max_datagram = 1200,
			},
		) ==
		.None,
	)
	defer conn.destroy(&s.transport); pair_settle(t, p)

	for id in ([]u64{0, 4, 8}) {
		n, e := conn.write(p.client, id, []u8{1}, true)
		assert(n == 1 && e == .None)
	}

	pair_settle(t, p)
	s.adopted = true
	s.transport.directional_limits = true
	s.transport.peer_uni = 0
	s.transport.peer_uni_streams = 32
	s.transport.peer_bidi_local = 4096
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	probe: Qpack_Cancel_Probe
	s.on_request_user = &probe
	s.on_request_release = qpack_cancel_probe_release
	s.on_request = qpack_cancel_probe_handler
	cancelled := live_in_stream(s, 0)
	cancelled.dispatched = true
	cancelled.phase = .Response
	cancelled.phase_until = 100
	cancelled.response.stream = {
		data = &probe,
		drop = qpack_cancel_probe_drop,
	}

	healthy := live_in_stream(s, 4)
	healthy.dispatched = true
	healthy.request.id = 4
	healthy.phase = .Handler
	healthy.phase_until = transport_now() + 10000
	// The transport opens local streams in order, and this fixture opens only
	// one: the decoder stream takes the first server unidirectional ID.
	s.decoder.id = 3
	s.decoder.n = len(s.decoder.data)
	assert(request_phase_tick_at(s, 100))
	testing.expect(t, cancelled.released && cancelled.cancel_pending && probe.dropped == 1 && probe.released == 1)
	live_write_out(s, &s.decoder)
	testing.expect(t, !s.dead && s.decoder.sent == 0)

	if s.dead {
		return
	}

	assert(live_prepare_response(s, healthy))
	live_write_response(s, healthy)
	testing.expect(t, healthy.request.completed && healthy.released && !s.dead && cancelled.cancel_pending)
	// Resume actual uni-stream credit by a small finite prefix, independently
	// of application feedback-buffer capacity. Cancellation can now be queued.
	s.transport.peer_uni = 17
	live_write_out(s, &s.decoder)
	testing.expect(t, s.decoder.sent > 0 && s.decoder.sent <= 17 && !s.dead)
	assert(live_cancel_request(s, cancelled))
	assert(request_phase_tick_at(s, 101))
	testing.expect(
		t,
		!cancelled.cancel_pending && probe.dropped == 1 && probe.released == 1 && s.qpack.stats.cancellations == 1,
	)
	producer := live_in_stream(s, 8)
	producer.ready = true
	producer.dispatched = true
	producer.phase = .Response
	producer.phase_until = transport_now() + 10000
	producer.response.stream = {
		data = &probe,
		drop = qpack_cancel_probe_drop,
		next = proc(_: rawptr, _: []u8) -> (int, Stream_Status) {return 0, .Failed},
	}

	live_write_response(s, producer)
	testing.expect(t, producer.released && !s.dead && probe.dropped == 2)
	reset_seen := false

	for buffer in s.transport.bufs {
		if buffer.used && buffer.id == 8 {
			reset_seen =
				buffer.reset &&
				buffer.want_stop &&
				buffer.reset_error == u64(Error_Code.H3_Internal_Error) &&
				buffer.stop_error == u64(Error_Code.H3_Internal_Error)
		}
	}

	testing.expect(t, reset_seen)
	live_release(s, producer)
	testing.expect_value(t, probe.dropped, 2)
	s.transport.phase = .Failed
	live_write_out(s, &s.decoder)
	testing.expect(t, s.dead)
}

@(test)
h3_phase_explicit_response_budget_is_finite_total_and_invalid_releases_once :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.config.request_phases = phase_test_policy()
	s.config.request_phases.response = 10 * time.Second
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	probe: Qpack_Cancel_Probe
	s.on_request_user = &probe
	s.on_request_release = qpack_cancel_probe_release
	s.on_request = proc(data: rawptr, r: ^Server_Request, out: ^Server_Response) -> Response_Status {
		budget := 60 * time.Second

		if r.id == 4 {
			budget = 0
		}; if r.id == 8 {
			budget = -1
		}; if r.id == 12 {
			budget = 25 * time.Hour
		}

		out^ = {
			status = 200,
			response_timeout = budget,
			stream = {data = data, drop = qpack_cancel_probe_drop},
		}

		return .Ready
	}

	before := transport_now()

	for id in ([]u64{0, 4, 8, 12}) {
		slot := live_in_stream(s, id)
		slot.dispatched = true
		slot.request.id = id
		slot.phase = .Handler
		slot.phase_until = before + 100000
		assert(live_prepare_response(s, slot))
	}

	explicit := live_in_stream(s, 0)
	ordinary := live_in_stream(s, 4)
	testing.expect(t, explicit.phase == .Response && explicit.phase_until >= before + 60000)
	testing.expect(
		t,
		ordinary.phase == .Response && ordinary.phase_until >= before + 10000 && ordinary.phase_until < before + 11000,
	)
	testing.expect(t, live_in_stream(s, 8).released && live_in_stream(s, 12).released && !s.dead)
	testing.expect_value(t, probe.dropped, 2)
	assert(request_phase_tick_at(s, before + 11000))
	testing.expect(t, !explicit.released && ordinary.released)
	end := explicit.phase_until
	assert(request_phase_tick_at(s, end))
	assert(request_phase_tick_at(s, end + 1))
	live_release(s, explicit)
	testing.expect(t, explicit.released && probe.released == 1 && !s.dead && !s.timeout_closing)
	testing.expect_value(t, probe.dropped, 4)
	s.config.request_phases = {}
	legacy := live_in_stream(s, 16)
	legacy.dispatched = true
	legacy.request.id = 16
	legacy.request.deadline = time.time_add(time.now(), 30 * time.Second)
	assert(live_prepare_response(s, legacy))
	assert(request_phase_tick_at(s, max(i64)))
	testing.expect(t, !legacy.released && legacy.phase == .None)
	live_release(s, legacy)
}

@(private)
producer_failure_case :: proc(t: ^testing.T, phases: bool) {
	s := new(Live)
	defer free(s)

	if phases {
		s.config.request_phases = phase_test_policy()
	}

	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	probe: Qpack_Cancel_Probe
	s.on_request_user = &probe
	s.on_request_release = qpack_cancel_probe_release
	s.on_request = qpack_cancel_probe_handler
	failed := live_in_stream(s, 0)
	failed.dispatched = true
	failed.ready = true
	failed.phase = .Response
	failed.phase_until = transport_now() + 1
	failed.response.stream = {
		data = &probe,
		drop = qpack_cancel_probe_drop,
		next = proc(_: rawptr, _: []u8) -> (int, Stream_Status) {return 0, .Failed},
	}

	defer live_release(s, failed)
	live_write_response(s, failed)
	testing.expect(t, failed.released && !s.dead && !s.timeout_closing && probe.dropped == 1 && probe.released == 1)

	if s.dead {
		return
	}

	healthy := live_in_stream(s, 4)
	healthy.dispatched = true
	healthy.request.id = 4
	healthy.phase = .Handler
	healthy.phase_until = transport_now() + 10000
	healthy.request.deadline = time.time_add(time.now(), 10 * time.Second)
	assert(live_prepare_response(s, healthy))
	testing.expect(t, healthy.ready && !healthy.released)
	live_release(s, failed)
	testing.expect(t, probe.dropped == 1 && probe.released == 1)
	live_release(s, healthy)
}

@(test)
h3_response_producer_failure_is_stream_local_with_both_phase_policies :: proc(t: ^testing.T) {
	producer_failure_case(t, false)
	producer_failure_case(t, true)
}

@(test)
h3_stream_reset_accepts_terminal_state_and_preserves_core_failure :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.adopted = true
	s.transport.initialized = true
	s.transport.phase = .Established
	slot := live_in_stream(s, 0)
	s.transport.bufs[0] = {
		used  = true,
		id    = 0,
		reset = true,
	}

	testing.expect(t, live_stream_reset(s, slot, .H3_Internal_Error) && !s.dead)
	s.transport.bufs[0].reset = false
	s.transport.bufs[0].fin_sent = true
	testing.expect(t, live_stream_reset(s, slot, .H3_Internal_Error) && !s.dead)
	s.transport.phase = .Failed
	testing.expect(t, !live_stream_reset(s, slot, .H3_Internal_Error) && s.dead)
}

@(private)
handler_failure_case :: proc(t: ^testing.T, phases: bool) {
	s := new(Live)
	defer free(s)

	if phases {
		s.config.request_phases = phase_test_policy()
	}

	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	probe: Qpack_Cancel_Probe
	s.on_request_user = &probe
	s.on_request_release = qpack_cancel_probe_release
	s.on_request = proc(data: rawptr, r: ^Server_Request, out: ^Server_Response) -> Response_Status {
		if r.id == 0 {
			out.stream = {
				data = data,
				drop = qpack_cancel_probe_drop,
			}

			return .Failed
		}

		out^ = {
			status = 200,
			body   = transmute([]u8)string("healthy"),
		}

		return .Ready
	}

	failed := live_in_stream(s, 0)
	failed.dispatched = true
	failed.phase = .Handler
	failed.phase_until = transport_now() + 10000
	failed.request.deadline = time.time_add(time.now(), 10 * time.Second)
	defer live_release(s, failed)
	alive := live_prepare_response(s, failed)
	testing.expect(
		t,
		alive && failed.released && !s.dead && !s.timeout_closing && probe.released == 1 && probe.dropped == 1,
	)

	if s.dead {
		return
	}

	healthy := live_in_stream(s, 4)
	healthy.dispatched = true
	healthy.request.id = 4
	healthy.phase = .Handler
	healthy.phase_until = transport_now() + 10000
	healthy.request.deadline = time.time_add(time.now(), 10 * time.Second)
	assert(live_prepare_response(s, healthy))
	testing.expect(t, healthy.ready && !s.dead)
	live_release(s, failed)
	live_release(s, healthy)
	testing.expect(t, probe.dropped == 1 && probe.released == 1)
}

@(test)
h3_handler_failed_is_stream_local_with_both_phase_policies :: proc(t: ^testing.T) {
	handler_failure_case(t, false)
	handler_failure_case(t, true)
}

@(private = "file")
Late_Upload_Probe :: struct {
	calls, released: int,
}

// An upload its body phase allows may outlast request_timeout. The handler's
// budget starts when the request is complete, so the handler still runs.
@(test)
h3_phase_handler_budget_starts_when_the_request_is_complete :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	probe: Late_Upload_Probe
	s.on_request_user = &probe
	s.on_request = proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
		(cast(^Late_Upload_Probe)user).calls += 1
		return .Pending
	}
	s.on_request_release = proc(user: rawptr, r: ^Server_Request) {
		(cast(^Late_Upload_Probe)user).released += 1
	}
	slot := &s.in_streams[0]
	slot.used = true
	slot.opened = true
	slot.msg.class = .Request
	slot.request.method = "POST"
	slot.request.target = "/"
	now := transport_now()
	// Opened 40 seconds ago under the default 30 second request_timeout, with
	// a body phase that still has time left.
	slot.handler_until = now - 10000
	slot.phase = .Body
	slot.phase_until = now + 60000
	slot.fin = true
	assert(live_request_frames(s, slot))
	testing.expect(t, slot.dispatched && slot.phase == .Handler && slot.phase_until >= now + 30000)
	assert(live_prepare_response(s, slot))
	testing.expect(t, !slot.released && !s.dead)
	testing.expect_value(t, probe.calls, 1)
	testing.expect_value(t, probe.released, 0)
	live_release(s, slot)
}
