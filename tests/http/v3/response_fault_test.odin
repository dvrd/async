package http3

import "core:testing"
import "core:time"

@(private = "file")
fault_many: [64]Field
@(private = "file")
fault_large: [7001]u8
@(private = "file")
fault_one: [3][1]Field

@(private = "file")
fault_handler :: proc(data: rawptr, r: ^Server_Request, out: ^Server_Response) -> Response_Status {
	out^ = {
		status = 200,
	}

	switch r.id {
	case 0:
		out.status = 99
	case 4:
		out.status = 600
	case 8:
		out.headers = fault_many[:]
	case 12:
		out.headers = fault_one[0][:]
	case 16:
		out.headers = fault_one[1][:]
	case 20:
		out.headers = fault_one[2][:]
	}

	return .Ready
}

// A response the handler built wrongly resets its own stream. The connection
// and the requests beside it are unaffected.
@(test)
h3_invalid_response_fails_only_its_stream :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)

	for &field in fault_many {
		field = {"x-many", "1", false}
	}

	for &octet in fault_large {
		octet = 'a'
	}

	fault_one[0][0] = {"x-bad", "line\nbreak", false}
	fault_one[1][0] = {"Upper", "case", false}
	fault_one[2][0] = {"x-large", string(fault_large[:]), false}
	released := 0
	s.on_request_user = &released
	s.on_request_release = proc(data: rawptr, _: ^Server_Request) {
		(cast(^int)data)^ += 1
	}
	s.on_request = fault_handler

	for id in ([]u64{0, 4, 8, 12, 16, 20, 24}) {
		slot := live_in_stream(s, id)
		slot.dispatched = true
		slot.request.id = id
		slot.request.deadline = time.time_add(time.now(), 30 * time.Second)
		testing.expectf(t, live_prepare_response(s, slot), "stream %d ended the connection", id)

		if id == 24 {
			testing.expect(t, slot.ready && !slot.released && slot.response_n > 0)
		} else {
			testing.expectf(t, slot.released && !slot.ready && slot.discard, "stream %d was not failed", id)
		}
	}

	testing.expect(t, !s.dead && s.reason == "")
	testing.expect_value(t, released, 6)
	live_release(s, live_in_stream(s, 24))
	testing.expect_value(t, released, 7)
}

// With phases off, the request deadline also bounds a request stream the
// peer opened and never finished, and cancels that stream alone.
@(test)
h3_unfinished_request_is_cancelled_at_its_deadline :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	now := time.now()

	stalled := live_in_stream(s, 0)
	stalled.opened = true
	stalled.request.deadline = time.time_add(now, -time.Second)
	append(&stalled.request_body, 1, 2, 3)

	waiting := live_in_stream(s, 4)
	waiting.opened = true
	waiting.request.deadline = time.time_add(now, 30 * time.Second)

	// Never a request stream: a unidirectional stream carries no deadline.
	control := live_in_stream(s, 2)
	control.opened = true

	for id in ([]u64{0, 4, 2}) {
		testing.expect(t, live_prepare_response(s, live_in_stream(s, id)))
	}

	testing.expect(t, stalled.released && stalled.discard && stalled.request_body == nil)
	testing.expect(t, !waiting.released && !waiting.discard && !control.released && !control.discard)
	testing.expect(t, !s.dead && !s.timeout_closing)
	testing.expect_value(t, s.qpack.stats.cancellations, 1)

	// Phases own the deadline when enabled.
	phased := new(Live)
	defer free(phased)
	phased.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&phased.qpack, &phased.enc, &phased.dec, {}).kind == .None)
	defer qpack_transport_destroy(&phased.qpack)
	slot := live_in_stream(phased, 0)
	slot.opened = true
	slot.request.deadline = time.time_add(now, -time.Second)
	testing.expect(t, live_prepare_response(phased, slot) && !slot.released)
}
