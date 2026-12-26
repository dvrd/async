package http3

import "core:time"
import "shared:async/http"
import "shared:async/quic"

Request_Body_Status :: enum u8 {
	Chunk,
	Pending,
	Done,
	Refused,
	Failed,
}

Request_Body :: struct {
	length:         i64,
	taken:          i64,
	reached:        u64,
	error:          Error,
	scope:          Error_Scope,
	waiting:        bool,
	moved:          bool,
	done:           bool,
	owes_continue:  bool,
	sends_continue: bool,
	handlers_turn:  bool,
	client_ms:      i64,
	rate_paid:      i64,
	rate:           http.Rate_Account,
}

BODY_MIN_RATE :: 500
BODY_RATE_GRACE :: 20 * time.Second

request_body_read :: proc(
	r: ^Server_Request,
	destination: []u8,
) -> (
	taken: int,
	status: Request_Body_Status,
) {
	slot := container_of(r, In_Stream, "request")
	s := r.live
	assert(s != nil, "a request that came from no connection has no body to read")
	assert(slot.used && slot.dispatched)
	assert(!slot.released, "the body of a released request is read")

	body := &slot.request_body
	body.waiting, body.moved = false, false

	for {
		status = live_body_advance(s, slot)

		if status != .Chunk || taken == len(destination) {
			break
		}

		taken += live_body_take(s, slot, destination[taken:])
	}

	if taken > 0 {
		body.owes_continue = false
		live_request_deadline(s, slot)
		return taken, .Chunk
	}

	if status == .Pending {
		body.waiting = true
		live_body_turn(s, slot, false)

		if body.owes_continue && len(destination) > 0 {
			body.owes_continue = false
			body.sends_continue = true
		}
	}

	return 0, status
}

request_body_ready :: proc(r: ^Server_Request) -> bool {
	assert(r.live != nil, "a request that came from no connection has no body to read")
	slot := container_of(r, In_Stream, "request")

	return slot.request_body.moved
}

live_request_deadline :: proc(s: ^Live, slot: ^In_Stream) {
	duration := s.config.request_timeout

	if duration <= 0 {
		duration = 30 * time.Second
	}

	slot.request.deadline = time.time_add(quic.turn_clock_wall(), duration)
	slot.deadline_us = transport_now_us() + duration_us(duration)
	request_phase_handler_start(s, slot, duration, transport_now())

	if slot.phase == .Body && slot.request_body.handlers_turn {
		slot.phase_until = slot.handler_until
	}
}

live_body_open :: proc(slot: ^In_Stream) -> bool {
	return slot.dispatched && !slot.extended && !slot.discard && !slot.released
}

live_body_unsent :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	buffer := quic.find_buf(&s.transport, slot.id)

	return !slot.fin && buffer != nil && !quic.stream_size_known(buffer)
}

live_body_unblock :: proc(s: ^Live, slot: ^In_Stream) {
	assert(slot.qpack_waiting)
	_ = live_body_advance(s, slot)

	if !slot.qpack_waiting {
		live_body_arrived(s, slot)
	}
}

live_body_turn :: proc(s: ^Live, slot: ^In_Stream, handlers: bool) {
	body := &slot.request_body

	if slot.phase != .Body || body.handlers_turn == handlers {
		return
	}

	now := transport_now()
	body.handlers_turn = handlers

	if !handlers {
		slot.phase_until = quic.idle_saturating_add(now, body.client_ms)
		return
	}

	body.client_ms = max(slot.phase_until - now, 0)
	live_request_deadline(s, slot)
}

live_body_grew :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	buffer := quic.find_buf(&s.transport, slot.id)
	assert(buffer != nil, "a stream that can be read has a buffer")
	reached := buffer.recv_base + u64(buffer.recv_n) + (1 if buffer.recv_fin else 0)
	grew := reached > slot.request_body.reached
	slot.request_body.reached = reached

	return grew
}

live_body_arrived :: proc(s: ^Live, slot: ^In_Stream) {
	slot.request_body.moved = true
	live_body_turn(s, slot, true)

	if s.config.on_request_body != nil && !slot.unhandled {
		s.config.on_request_body(s.config.on_request_user, &slot.request)
	}
}

live_body_begin :: proc(s: ^Live, slot: ^In_Stream, length: i64) {
	assert(!slot.dispatched)
	slot.request_body.length = length
	slot.request_body.owes_continue = live_owes_continue(s, slot)
	slot.dispatched = true
	slot.unhandled = true
	s.request_decoded = true
	live_body_turn(s, slot, true)

	if slot.fin && slot.parsed == slot.contig {
		live_body_end(s, slot)
	}
}

live_body_advance :: proc(s: ^Live, slot: ^In_Stream) -> Request_Body_Status {
	body := &slot.request_body

	for {
		if body.error != nil { return .Failed }
		if slot.request.refusal != {} { return .Refused }
		if body.done || slot.extended { return .Done }

		held := slot.contig - slot.parsed
		payload := slot.frame_active && slot.frame_kind == FRAME_DATA

		if payload && (held > 0 || live_body_waits(s, slot)) {
			return .Chunk
		}

		if slot.frame_active && held > 0 {
			amount := int(min(slot.frame_remaining, u64(held)))
			slot.parsed += amount
			slot.frame_remaining -= u64(amount)
			slot.frame_active = slot.frame_remaining > 0
			continue
		}

		if !slot.frame_active && live_body_frame(s, slot) {
			continue
		}

		if slot.qpack_waiting {
			return .Pending
		}

		if live_body_fill(s, slot) {
			continue
		}

		if !slot.fin {
			return .Pending
		}

		live_body_end(s, slot)
	}
}

live_body_waits :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	buffer := quic.find_buf(&s.transport, slot.id)

	return buffer != nil && buffer.recv_n > 0 && !buffer.recv_reset
}

live_body_take :: proc(s: ^Live, slot: ^In_Stream, destination: []u8) -> int {
	assert(slot.frame_active && slot.frame_kind == FRAME_DATA)
	room := destination[:int(min(u64(len(destination)), slot.frame_remaining))]
	taken := copy(room, slot.buf[slot.parsed:slot.contig])
	slot.parsed += taken

	if taken == 0 {
		taken = live_body_receive(s, slot, room)
	}

	slot.frame_remaining -= u64(taken)
	slot.frame_active = slot.frame_remaining > 0
	slot.request_body.taken += i64(taken)

	return taken
}

live_body_fill :: proc(s: ^Live, slot: ^In_Stream) -> (moved: bool) {
	if slot.fin {
		return false
	}

	if slot.parsed > 0 {
		copy(slot.buf, slot.buf[slot.parsed:slot.contig])
		slot.contig -= slot.parsed
		slot.parsed = 0
	}

	assert(slot.contig < len(slot.buf), "a frame the reader waits for fits its buffer")
	taken := live_body_receive(s, slot, slot.buf[slot.contig:])
	slot.contig += taken
	used_mark(&slot.buf_used, slot.contig)

	return taken > 0 || slot.fin || slot.request_body.error != nil
}

live_body_receive :: proc(s: ^Live, slot: ^In_Stream, destination: []u8) -> int {
	buffer := quic.find_buf(&s.transport, slot.id)

	if buffer == nil || buffer.recv_reset {
		return 0
	}

	taken, fin, error := quic.read(&s.transport, slot.id, destination)

	if error != .None {
		live_body_fail(slot, connection_error(.H3_Internal_Error), .Local)
		return 0
	}

	slot.fin = fin

	return taken
}

live_body_frame :: proc(s: ^Live, slot: ^In_Stream) -> (moved: bool) {
	kind, length, header, error := normal_frame_header(slot.buf[slot.parsed:slot.contig])

	if error == .Need_Input {
		return false
	}

	if error != nil {
		live_body_fail(slot, error, .None)
		return true
	}

	message := slot.msg

	if refused, scope := stream_frame(&message, .Client, kind); refused != nil {
		live_body_fail(slot, refused, scope)
		return true
	}

	if kind == FRAME_HEADERS {
		return live_body_trailers(s, slot, message, u64(header) + length)
	}

	if kind == FRAME_DATA && !live_body_admits(s, slot, length) {
		return true
	}

	slot.msg = message
	slot.parsed += header
	slot.frame_kind = kind
	slot.frame_remaining = length
	slot.frame_active = length > 0

	return true
}

live_body_admits :: proc(s: ^Live, slot: ^In_Stream, length: u64) -> bool {
	body := &slot.request_body
	limit := i64(live_request_body_limit(s))
	assert(body.taken <= limit)

	if body.length >= 0 && length > u64(body.length - body.taken) {
		live_body_fail(slot, stream_error(.H3_Message_Error))
		return false
	}

	if length > u64(limit - body.taken) {
		live_body_refuse(slot, .Content_Too_Large)
		return false
	}

	return true
}

live_body_trailers :: proc(
	s: ^Live,
	slot: ^In_Stream,
	message: Stream,
	size: u64,
) -> (
	moved: bool,
) {
	blocked := slot.qpack_waiting
	slot.qpack_waiting = false

	if size > u64(len(slot.buf)) {
		live_body_refuse(slot, .Request_Header_Fields_Too_Large)
		return true
	}

	frame, consumed, error, scope := frame_decode(
		slot.buf[slot.parsed:slot.contig],
		u64(len(slot.buf)),
	)

	if error == .Need_Input {
		return false
	}

	if error != nil {
		live_body_fail(slot, error, scope)
		return true
	}

	if !qpack_out_room(&s.decoder, 16) {
		slot.qpack_waiting = true
		return false
	}

	if !live_slot_fields(s, slot, true) {
		live_body_fail(slot, stream_error(.H3_Internal_Error), .Local)
		return true
	}

	section: Section_Decoded
	section, _, error, scope = headers_decode_section(
		&s.dec,
		slot.id,
		frame.payload,
		slot.request_trailers,
		slot.trailer_storage,
		.Trailer,
		true,
	)

	if error == .Blocked {
		s.qpack.stats.blocked_sections += 0 if blocked else 1
		slot.qpack_waiting = true
		return false
	}

	if error == .Destination_Undersized || error == .Limit_Exceeded {
		live_body_refuse(slot, .Request_Header_Fields_Too_Large)
		return true
	}

	if error != nil {
		live_body_fail(slot, error, scope)
		return true
	}

	if section.acknowledge {
		if unsent := qpack_ack_section(&s.qpack, &s.decoder, slot.id); unsent != nil {
			live_body_fail(slot, unsent, .None)
			return true
		}
	}

	trailers := slot.request_trailers[:section.count]

	if checked, _ := trailers_check(
		trailers,
		request_field_limit(s.config),
		request_field_bytes(s.config),
	); checked != nil {
		live_body_fail(slot, stream_error(.H3_Message_Error))
		return true
	}

	slot.request.trailers = trailers
	slot.msg = message
	slot.parsed += consumed

	return true
}

live_body_end :: proc(s: ^Live, slot: ^In_Stream) {
	assert(slot.fin)
	body := &slot.request_body

	if slot.frame_active || slot.parsed != slot.contig {
		live_body_fail(slot, connection_error(.H3_Frame_Error))
		return
	}

	if body.length >= 0 && body.taken != body.length {
		live_body_fail(slot, stream_error(.H3_Message_Error))
		return
	}

	body.done = true

	if slot.phase == .Body {
		live_request_deadline(s, slot)
		slot.phase = .Handler
		slot.phase_until = slot.handler_until
	}
}

live_body_refuse :: proc(slot: ^In_Stream, status: http.HTTP_Status) {
	slot.request.refusal = status

	if slot.ready {
		live_body_fail(slot, stream_error(.H3_Excessive_Load), .Rejected)
	}
}

live_body_fail :: proc(
	slot: ^In_Stream,
	error: Error,
	scope: Error_Scope,
	reason := Release_Reason.Malformed,
) {
	assert(error != nil && slot.request_body.error == nil)
	slot.request_body.error = error
	slot.request_body.scope = scope
	slot.request.release_reason = reason
}

live_body_settle :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	body := &slot.request_body

	if body.error == nil || slot.released {
		return !s.dead
	}

	if body.scope != .Stream {
		die_h3(s, "request body", body.error, body.scope)
		return false
	}

	code := error_code(body.error, body.scope)

	return live_stream_error(s, slot, code, slot.request.release_reason)
}

live_body_rate :: proc(s: ^Live, slot: ^In_Stream, now: i64) -> bool {
	body := &slot.request_body
	rate := i64(s.config.body_min_rate)

	if slot.request.body_min_rate != 0 {
		rate = i64(slot.request.body_min_rate)
	}

	if rate == 0 {
		rate = BODY_MIN_RATE
	}

	if rate < 0 || body.done || !live_body_open(slot) {
		live_rate_clear(s, &body.rate)
		return true
	}

	room := quic.credit_room(&s.transport)
	least := min(u64(rate), s.transport.credit.window / 4)
	waiting := body.waiting && !body.moved && !body.owes_continue && room >= least

	if !waiting && !body.rate.waiting {
		return true
	}

	body.rate.rate = rate
	body.rate.grace = s.config.body_rate_grace if s.config.body_rate_grace > 0 else BODY_RATE_GRACE
	at := transport_now() if now == LIVE_NOW_LAZY else now
	live_rate_tick(s, &body.rate, at * i64(time.Millisecond), waiting)

	if body.moved {
		return true
	}

	http.rate_pay(&body.rate, body.taken - body.rate_paid)
	body.rate_paid = body.taken

	if !http.rate_failed(body.rate) {
		return true
	}

	return live_stream_error(s, slot, .H3_Request_Cancelled, .Deadline)
}

live_body_spare :: proc(s: ^Live) {
	if s.open_requests == 0 || !quic.credit_window_short(&s.transport) {
		return
	}

	parked: u64

	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(s, slot_at) or_continue

		if !slot.used || !live_body_open(slot) || slot.request_body.waiting {
			continue
		}

		if buffer := quic.find_buf(&s.transport, slot.id); buffer != nil {
			parked += u64(buffer.recv_n)
		}
	}

	quic.credit_window_spare(&s.transport, parked)
}
